"""Evaluate the classifier on the large real-code corpus.

Run:  python -m ml.corpus.build   (once, needs internet)
      python -m ml.evaluate_corpus

Two tests, both free of "the same file in train and test":
1. Leave-repos-out cross-validation: every fold tests on repositories the
   model never saw.
2. Train on the corpus, test on the 151 hand-written samples (a set made by a
   human, independent of the analyzer's rules).

Chance level is 50% balanced accuracy (always guessing one class). A length-only baseline is included. If a model that only looks at how long the
snippet is scores the same, the text model has learned nothing real.

Results go to ml/metrics_corpus.json.
"""

import json
import os
import warnings

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import balanced_accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer

from ml.classifier import build_pipeline, training_data
from ml.corpus.dataset import load

warnings.filterwarnings("ignore")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "metrics_corpus.json")
MAX_PER_CLASS_PER_LANG = 350  # keep classes and languages balanced and training fast


def balance(rows, seed=42):
    """Down-sample so each (language, class) has at most MAX_PER_CLASS_PER_LANG."""
    rng = np.random.default_rng(seed)
    out = []
    for lang in sorted({r["language"] for r in rows}):
        for label in (0, 1):
            group = [r for r in rows if r["language"] == lang and r["label"] == label]
            idx = rng.permutation(len(group))[:MAX_PER_CLASS_PER_LANG]
            out.extend(group[i] for i in idx)
    return out


def length_features(texts):
    return np.array([[len(t.splitlines()), len(t) / 100.0] for t in texts])


def length_baseline():
    return make_pipeline(FunctionTransformer(length_features), LogisticRegression(class_weight="balanced"))


def text_model():
    return build_pipeline(fit_prior=False)


def scores(y_true, y_pred):
    p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, labels=[0, 1], zero_division=0)
    return {
        "balanced_accuracy": round(100 * balanced_accuracy_score(y_true, y_pred), 1),
        "needs_improvement": {"precision": round(100 * p[0], 1), "recall": round(100 * r[0], 1), "f1": round(100 * f[0], 1)},
        "good_code": {"precision": round(100 * p[1], 1), "recall": round(100 * r[1], 1), "f1": round(100 * f[1], 1)},
    }


def repo_cv(rows, make_model, folds=5):
    X = [r["code"] for r in rows]
    y = np.array([r["label"] for r in rows])
    groups = [r["repo"] for r in rows]
    pred = np.zeros(len(rows), dtype=int)
    for tr, te in GroupKFold(n_splits=folds).split(X, y, groups):
        model = make_model()
        model.fit([X[i] for i in tr], y[tr])
        pred[te] = model.predict([X[i] for i in te])
    return pred, y


def main():
    rows = load()
    by_lang = {}
    for r in rows:
        by_lang.setdefault(r["language"], {"good": 0, "needs_improvement": 0})["good" if r["label"] else "needs_improvement"] += 1
    balanced = balance(rows)
    print("corpus:", len(rows), "snippets; balanced subset:", len(balanced))
    result = {
        "label_meaning": "Needs Improvement = our analyzer reports at least one finding; Good Code = it reports none",
        "corpus_snippets": len(rows),
        "per_language_counts": by_lang,
        "balanced_subset": len(balanced),
        "tests": {},
    }

    models = {"text_tfidf_naive_bayes": text_model, "baseline_length_only": length_baseline}
    # 1. leave-repos-out
    cv = {}
    for name, make in models.items():
        pred, y = repo_cv(balanced, make)
        cv[name] = {"overall": scores(y, pred)}
        for lang in sorted({r["language"] for r in balanced}):
            idx = [i for i, r in enumerate(balanced) if r["language"] == lang]
            cv[name][lang] = scores(y[idx], pred[idx])
    result["tests"]["leave_repos_out_cv"] = cv

    # 2. train on corpus, test on the hand-written samples
    X_hand, y_hand = training_data()
    y_hand = np.array(y_hand)
    hand = {}
    for name, make in models.items():
        model = make()
        model.fit([r["code"] for r in balanced], [r["label"] for r in balanced])
        hand[name] = scores(y_hand, model.predict(X_hand))
    result["tests"]["train_on_corpus_test_on_hand_written_151"] = hand

    with open(OUT, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps({k: {m: v["overall"]["balanced_accuracy"] if "overall" in v else v["balanced_accuracy"] for m, v in t.items()} for k, t in result["tests"].items()}, indent=2))
    for lang in sorted(by_lang):
        print(lang, by_lang[lang], "text model balanced acc:", cv["text_tfidf_naive_bayes"].get(lang, {}).get("balanced_accuracy"))


if __name__ == "__main__":
    main()
