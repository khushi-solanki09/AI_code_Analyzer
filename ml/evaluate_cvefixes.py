"""Evaluate on an INDEPENDENT dataset: DetectVul/CVEFixes (Hugging Face).

Labels come from real CVE security fixes, not from our analyzer. Python only.
Download the two parquet files from the dataset's `data` folder and put them in
ml/corpus/data/hf/train.parquet and test.parquet, then:

    python -m ml.evaluate_cvefixes

A function is "vulnerable" (0 in our Good/Needs Improvement convention) when
any of its lines is marked vulnerable. Indentation was stripped by the dataset,
so only the parseable functions can go through the rule engine.
"""

import ast
import json
import os
import warnings

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.pipeline import make_pipeline

from ml.bug_detector import detect_bugs
from ml.evaluate_corpus import length_baseline, scores, text_model

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.path.join(HERE, "corpus", "data", "hf")
OUT = os.path.join(HERE, "metrics_cvefixes.json")


def load(name):
    import pandas as pd

    d = pd.read_parquet(os.path.join(DIR, name + ".parquet"))
    code = ["\n".join(a) for a in d["raw_lines"]]
    y = np.array([0 if len(a) and np.max(a) else 1 for a in d["label"]])  # 0 = vulnerable
    return code, y


def dedupe(Xtr, ytr, Xte, yte):
    """Drop repeated functions in train, and test functions that also appear in train."""
    seen, keep = set(), []
    for i, c in enumerate(Xtr):
        if c not in seen:
            seen.add(c)
            keep.append(i)
    Xtr, ytr = [Xtr[i] for i in keep], ytr[keep]
    in_train = set(Xtr)
    keep = [i for i, c in enumerate(Xte) if c not in in_train]
    return Xtr, ytr, [Xte[i] for i in keep], yte[keep]


def unlike_training(Xtr, Xte, threshold=0.8):
    """Indexes of test functions whose most similar training function has cosine similarity below threshold."""
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5)).fit(Xtr + Xte)
    a, b = vec.transform(Xte), vec.transform(Xtr)
    best = np.concatenate([cosine_similarity(a[i:i + 300], b).max(axis=1) for i in range(0, a.shape[0], 300)])
    return [i for i, v in enumerate(best) if v < threshold]


def char_lr():
    return make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=30000, sublinear_tf=True),
                         LogisticRegression(max_iter=2000, class_weight="balanced"))


def rule_engine_on(code, y):
    """How often do our security rules flag real vulnerable functions? Parseable ones only."""
    rows = []
    for c, label in zip(code, y):
        try:
            ast.parse(c)
        except (SyntaxError, ValueError, RecursionError):
            continue
        rows.append((c, label))
    flagged = np.array([int(any(f["category"] == "Security" for f in detect_bugs(c, "Python"))) for c, _ in rows])
    truth = np.array([label for _, label in rows])
    vuln, safe = truth == 0, truth == 1
    return {"parseable_functions": len(rows), "vulnerable_among_them": int(vuln.sum()),
            "security_rules_flag_vulnerable_pct": round(100 * flagged[vuln].mean(), 1) if vuln.any() else None,
            "security_rules_flag_safe_pct": round(100 * flagged[safe].mean(), 1) if safe.any() else None}


def main():
    Xtr, ytr = load("train")
    Xte, yte = load("test")
    raw = {"train": len(Xtr), "test": len(Xte)}
    Xtr, ytr, Xte, yte = dedupe(Xtr, ytr, Xte, yte)
    strict = unlike_training(Xtr, Xte)
    result = {"dataset": "DetectVul/CVEFixes (Hugging Face), Python", "raw_sizes": raw,
              "after_removing_duplicates": {"train": len(Xtr), "test": len(Xte), "vulnerable_share_test_pct": round(100 * float((yte == 0).mean()), 1)},
              "strict_test_subset": {"size": len(strict), "meaning": "test functions with no similar function (cosine < 0.8) in train",
                                     "vulnerable_share_pct": round(100 * float((yte[strict] == 0).mean()), 1)},
              "models": {}}
    for name, make in {"tfidf_naive_bayes": text_model, "char_tfidf_logreg": char_lr, "length_only": length_baseline}.items():
        m = make()
        m.fit(Xtr, ytr)
        pred = m.predict(Xte)
        result["models"][name] = {"deduplicated_test": scores(yte, pred), "strict_test_subset": scores(yte[strict], pred[strict])}
        print("%-20s deduplicated %.1f | strict subset %.1f (balanced accuracy)" % (
            name, result["models"][name]["deduplicated_test"]["balanced_accuracy"], result["models"][name]["strict_test_subset"]["balanced_accuracy"]))
    result["rule_engine"] = rule_engine_on(Xte, yte)
    print(result["rule_engine"], "sizes", result["after_removing_duplicates"], result["strict_test_subset"])
    with open(OUT, "w") as f:
        json.dump(result, f, indent=2, default=float)


if __name__ == "__main__":
    main()
