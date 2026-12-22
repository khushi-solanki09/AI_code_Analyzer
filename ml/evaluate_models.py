"""Compare many model families on the independent datasets.

    python -m ml.evaluate_models                     # everything (slow: tens of minutes)
    python -m ml.evaluate_models synthetic_java      # one dataset

Models: character TF-IDF + logistic regression (reference), linear SVM, random
forest, LightGBM on text, LightGBM on analyzer features only, hybrid (text +
analyzer features) with LightGBM and with logistic regression, a character CNN
and a token BiLSTM (PyTorch, CPU).

Same rules as before: duplicates removed, one fixed split per dataset, the
neural nets pick their epoch on a validation slice of the TRAINING data, and
everything is also scored on the "strict" part of the test set (nothing
similar in training). Results: ml/metrics_models.json
"""

import json
import os
import re
import sys
import time
import warnings

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import balanced_accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from ml.evaluate_corpus import scores
from ml.evaluate_cvefixes import dedupe, unlike_training
from ml.evaluate_cvefixes import load as load_cvefixes
from ml.evaluate_independent import DIR, synthetic
from ml.hybrid_features import extract

warnings.filterwarnings("ignore")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "metrics_models.json")
FEATURE_CACHE = os.path.join(DIR, "features")
ANALYZER = {"python": "Python", "javascript": "JavaScript", "java": "Java", "c++": "C++", "c": "C++"}
MAX_TRAIN = 10_000
TOKEN = re.compile(r"[A-Za-z_][A-Za-z_0-9]*|\d+|[^\sA-Za-z_\d]")
SEED = 42


# ---------------------------------------------------------------- datasets
def split_dedupe(X, y, seed=SEED):
    seen, keep = set(), []
    for i, c in enumerate(X):
        if c not in seen:
            seen.add(c)
            keep.append(i)
    X, y = [X[i] for i in keep], np.array(y)[keep]
    return train_test_split(X, y, test_size=0.25, random_state=seed, stratify=y)


def cap(Xtr, ytr, n=MAX_TRAIN):
    if len(Xtr) <= n:
        return Xtr, ytr
    idx = np.random.default_rng(SEED).permutation(len(Xtr))[:n]
    return [Xtr[i] for i in idx], ytr[idx]


def datasets():
    out = {}
    syn = synthetic()
    for lang in ("python", "javascript", "java", "c++"):
        sub = syn[syn.lang == lang]
        Xtr, Xte, ytr, yte = split_dedupe(list(sub.body), sub.y.to_numpy())
        out["synthetic_" + lang] = (Xtr, ytr, Xte, yte, ANALYZER[lang])
    Xtr, ytr = load_cvefixes("train")
    Xte, yte = load_cvefixes("test")
    Xtr, ytr, Xte, yte = dedupe(Xtr, ytr, Xte, yte)
    out["cvefixes_python"] = (Xtr, ytr, Xte, yte, "Python")
    tr = pd.read_parquet(os.path.join(DIR, "devign_train.parquet"))
    te = pd.read_parquet(os.path.join(DIR, "devign_test.parquet"))
    Xtr, ytr = list(tr.func), 1 - tr.target.to_numpy()
    Xte, yte = list(te.func), 1 - te.target.to_numpy()
    Xtr, ytr, Xte, yte = dedupe(Xtr, ytr, Xte, yte)
    Xtr, ytr = cap(Xtr, ytr)
    out["devign_c"] = (Xtr, ytr, Xte, yte, "C++")
    j = pd.read_parquet(os.path.join(DIR, "java_small.parquet"))
    Xtr, Xte, ytr, yte = split_dedupe(list(j.func), 1 - j.target.to_numpy())
    out["java_small"] = (Xtr, ytr, Xte, yte, "Java")
    return out


def features(name, split, codes, language):
    os.makedirs(FEATURE_CACHE, exist_ok=True)
    path = os.path.join(FEATURE_CACHE, "%s_%s_%d.npy" % (name, split, len(codes)))
    if os.path.exists(path):
        return np.load(path)
    X = np.array([extract(c, language) for c in codes])
    np.save(path, X)
    return X


# ---------------------------------------------------------------- neural nets
def _torch():
    import torch
    torch.set_num_threads(2)
    torch.manual_seed(SEED)
    return torch


def tokens(text):
    return TOKEN.findall(text)


def train_net(net_factory, Xtr_ids, ytr, Xte_ids, epochs, lr=2e-3, batch=64):
    """Train on 90% of the training data; keep the epoch that is best on the other 10%."""
    torch = _torch()
    nn = torch.nn
    rng = np.random.default_rng(SEED)
    order = rng.permutation(len(ytr))
    cut = max(1, int(0.9 * len(order)))
    tr_i, va_i = order[:cut], order[cut:]
    net = net_factory()
    counts = np.bincount(ytr[tr_i], minlength=2).astype(float)
    weight = torch.tensor(counts.sum() / (2 * np.maximum(counts, 1)), dtype=torch.float32)
    loss_fn = nn.CrossEntropyLoss(weight=weight)
    opt = torch.optim.Adam(net.parameters(), lr=lr)
    X = torch.tensor(Xtr_ids)
    y = torch.tensor(ytr)

    def predict(ids):
        net.eval()
        out = []
        with torch.no_grad():
            for i in range(0, len(ids), 256):
                out.append(net(torch.tensor(ids[i:i + 256])).argmax(1).numpy())
        return np.concatenate(out)

    best, best_state = -1, None
    for _ in range(epochs):
        net.train()
        perm = torch.tensor(rng.permutation(tr_i))
        for i in range(0, len(perm), batch):
            b = perm[i:i + batch]
            opt.zero_grad()
            loss_fn(net(X[b]), y[b]).backward()
            opt.step()
        val = balanced_accuracy_score(ytr[va_i], predict(Xtr_ids[va_i])) if len(va_i) else 0
        if val > best:
            best, best_state = val, {k: v.clone() for k, v in net.state_dict().items()}
    net.load_state_dict(best_state)
    return predict(Xte_ids)


def cnn_predict(Xtr, ytr, Xte, maxlen=2000, epochs=8):
    torch = _torch()
    nn = torch.nn

    def ids(texts):
        arr = np.zeros((len(texts), maxlen), dtype=np.int64)
        for i, t in enumerate(texts):
            b = [min(ord(ch), 255) + 1 for ch in t[:maxlen]]
            arr[i, :len(b)] = b
        return arr

    class Net(nn.Module):
        def __init__(self):
            super().__init__()
            self.emb = nn.Embedding(257, 32, padding_idx=0)
            self.convs = nn.ModuleList([nn.Conv1d(32, 64, k, padding=k // 2) for k in (3, 5, 7)])
            self.drop = nn.Dropout(0.3)
            self.fc = nn.Linear(64 * 3, 2)

        def forward(self, x):
            h = self.emb(x).transpose(1, 2)
            h = torch.cat([torch.relu(c(h)).max(dim=2).values for c in self.convs], dim=1)
            return self.fc(self.drop(h))

    return train_net(Net, ids(Xtr), ytr, ids(Xte), epochs)


def bilstm_predict(Xtr, ytr, Xte, maxlen=300, epochs=6):
    torch = _torch()
    nn = torch.nn
    freq = {}
    for t in Xtr:
        for w in tokens(t):
            freq[w] = freq.get(w, 0) + 1
    vocab = {w: i + 2 for i, (w, c) in enumerate(sorted(freq.items(), key=lambda kv: -kv[1])[:20000]) if c >= 2}

    def ids(texts):
        arr = np.zeros((len(texts), maxlen), dtype=np.int64)
        for i, t in enumerate(texts):
            b = [vocab.get(w, 1) for w in tokens(t)[:maxlen]]
            arr[i, :len(b)] = b
        return arr

    class Net(nn.Module):
        def __init__(self):
            super().__init__()
            self.emb = nn.Embedding(len(vocab) + 2, 64, padding_idx=0)
            self.rnn = nn.LSTM(64, 64, batch_first=True, bidirectional=True)
            self.drop = nn.Dropout(0.3)
            self.fc = nn.Linear(128, 2)

        def forward(self, x):
            h, _ = self.rnn(self.emb(x))
            return self.fc(self.drop(h.max(dim=1).values))

    return train_net(Net, ids(Xtr), ytr, ids(Xte), epochs)


# ---------------------------------------------------------------- evaluation
def lgbm():
    return LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31, colsample_bytree=0.4, subsample=0.8, subsample_freq=1,
                          class_weight="balanced", random_state=SEED, n_jobs=2, verbose=-1)


def run_dataset(name, data, only=None):
    Xtr, ytr, Xte, yte, lang = data
    strict = unlike_training(Xtr, Xte)
    t0 = time.time()
    Ftr, Fte = features(name, "train", Xtr, lang), features(name, "test", Xte, lang)
    print("[%s] train %d test %d strict %d | features %.0fs" % (name, len(Xtr), len(Xte), len(strict), time.time() - t0), flush=True)

    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=30000, sublinear_tf=True).fit(Xtr)
    word = TfidfVectorizer(tokenizer=tokens, token_pattern=None, ngram_range=(1, 2), max_features=5000, sublinear_tf=True).fit(Xtr)
    Ctr, Cte = char.transform(Xtr), char.transform(Xte)
    Wtr, Wte = word.transform(Xtr), word.transform(Xte)
    scaler = StandardScaler().fit(np.log1p(Ftr))
    Str, Ste = scaler.transform(np.log1p(Ftr)), scaler.transform(np.log1p(Fte))

    def fit_predict(make, A, B):
        m = make()
        m.fit(A, ytr)
        return m.predict(B)

    lr = lambda: LogisticRegression(max_iter=3000, class_weight="balanced")  # noqa: E731
    runs = {
        "char_logreg (reference)": lambda: fit_predict(lr, Ctr, Cte),
        "linear_svm": lambda: fit_predict(lambda: LinearSVC(C=0.5, class_weight="balanced"), Ctr, Cte),
        "random_forest": lambda: fit_predict(lambda: RandomForestClassifier(300, class_weight="balanced_subsample", n_jobs=2, random_state=SEED, min_samples_leaf=2), Wtr, Wte),
        "lightgbm_text": lambda: fit_predict(lgbm, Wtr.astype(np.float32), Wte.astype(np.float32)),
        "lightgbm_analyzer_features_only": lambda: fit_predict(lgbm, Ftr, Fte),
        "hybrid_lightgbm (text + analyzer)": lambda: fit_predict(lgbm, hstack([Wtr, csr_matrix(Ftr)]).tocsr().astype(np.float32), hstack([Wte, csr_matrix(Fte)]).tocsr().astype(np.float32)),
        "hybrid_logreg (char text + analyzer)": lambda: fit_predict(lr, hstack([Ctr, csr_matrix(Str)]).tocsr(), hstack([Cte, csr_matrix(Ste)]).tocsr()),
        "cnn_chars": lambda: cnn_predict(Xtr, ytr, Xte),
        "bilstm_tokens": lambda: bilstm_predict(Xtr, ytr, Xte),
    }
    result = {"train": len(Xtr), "test": len(Xte), "strict_test": len(strict), "models": {}}
    for mname, run in runs.items():
        if only and not any(o in mname for o in only):
            continue
        t = time.time()
        pred = np.asarray(run())
        s_all, s_strict = scores(yte, pred), scores(yte[strict], pred[strict]) if strict else None
        result["models"][mname] = {"all_test": s_all, "strict": s_strict, "seconds": round(time.time() - t)}
        print("  %-38s all %5.1f | strict %5s | %4ds" % (mname, s_all["balanced_accuracy"], s_strict["balanced_accuracy"] if s_strict else "-", time.time() - t), flush=True)
    return result


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    only = [a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--models=")]
    only = only[0].split(",") if only else None
    data = datasets()
    results = json.load(open(OUT)) if os.path.exists(OUT) else {}
    for name, d in data.items():
        if args and name not in args:
            continue
        results[name] = run_dataset(name, d, only)
        with open(OUT, "w") as f:
            json.dump(results, f, indent=2, default=float)


if __name__ == "__main__":
    main()
