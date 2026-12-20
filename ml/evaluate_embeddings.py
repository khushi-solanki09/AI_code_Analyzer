"""Do learned embeddings beat the current TF-IDF + Naive Bayes classifier?

Run:  python -m ml.evaluate_embeddings      (needs the corpus and `pip install gensim`)

Same protocol as ml/evaluate_corpus.py: leave-repos-out cross-validation on the
balanced corpus, then train on the corpus and test on the 151 hand-written
samples. Anything that learns from data (TF-IDF, SVD, FastText) is fitted
inside each training fold only, so the test repositories are never seen.

Pretrained code models (CodeBERT, UniXcoder) are NOT tested: their weights are
hosted on Hugging Face, which this workspace cannot reach. The embeddings here
are learned from our own corpus.

Results go to ml/metrics_embeddings.json.
"""

import json
import os
import re
import warnings

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from ml.classifier import training_data
from ml.corpus.dataset import load
from ml.evaluate_corpus import balance, length_baseline, repo_cv, scores, text_model

warnings.filterwarnings("ignore")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "metrics_embeddings.json")
TOKEN = re.compile(r"[A-Za-z_][A-Za-z_0-9]*|\d+|[^\sA-Za-z_\d]")


def tokens(text):
    return TOKEN.findall(text)


class FastTextEmbedder(BaseEstimator, TransformerMixin):
    """Learns subword embeddings from the training code only, then averages them per snippet."""

    def __init__(self, dim=64, epochs=10):
        self.dim = dim
        self.epochs = epochs

    def fit(self, texts, y=None):
        from gensim.models import FastText
        self.model_ = FastText(sentences=[tokens(t) for t in texts], vector_size=self.dim, window=5,
                               min_count=2, epochs=self.epochs, workers=1, seed=42, min_n=2, max_n=5)
        return self

    def transform(self, texts):
        out = np.zeros((len(texts), self.dim))
        for i, t in enumerate(texts):
            toks = tokens(t)
            if toks:
                out[i] = np.mean([self.model_.wv[w] for w in toks], axis=0)
        return out


def lr():
    return LogisticRegression(max_iter=2000, class_weight="balanced")


def char_tfidf_lr():
    return make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=30000, sublinear_tf=True), lr())


def lsa_lr():
    return make_pipeline(TfidfVectorizer(tokenizer=tokens, token_pattern=None, ngram_range=(1, 2), max_features=30000, sublinear_tf=True),
                         TruncatedSVD(200, random_state=42), lr())


def fasttext_lr():
    return make_pipeline(FastTextEmbedder(), lr())


MODELS = {
    "current_tfidf_naive_bayes": text_model,
    "baseline_length_only": length_baseline,
    "char_tfidf_logreg": char_tfidf_lr,
    "lsa_200_logreg": lsa_lr,
    "fasttext_64_logreg": fasttext_lr,
}


def main():
    balanced = balance(load())
    y_hand = np.array(training_data()[1])
    X_hand = training_data()[0]
    result = {"balanced_subset": len(balanced), "pretrained_code_models": "not tested: Hugging Face is unreachable from this workspace",
              "leave_repos_out_cv": {}, "train_on_corpus_test_on_hand_written_151": {}}
    for name, make in MODELS.items():
        pred, y = repo_cv(balanced, make)
        entry = {"overall": scores(y, pred)}
        for lang in sorted({r["language"] for r in balanced}):
            idx = [i for i, r in enumerate(balanced) if r["language"] == lang]
            entry[lang] = scores(y[idx], pred[idx])
        result["leave_repos_out_cv"][name] = entry
        model = make()
        model.fit([r["code"] for r in balanced], [r["label"] for r in balanced])
        result["train_on_corpus_test_on_hand_written_151"][name] = scores(y_hand, model.predict(X_hand))
        print("%-28s unseen repos %5.1f | hand-written %5.1f | python %5.1f js %5.1f java %5.1f cpp %5.1f" % (
            name, entry["overall"]["balanced_accuracy"], result["train_on_corpus_test_on_hand_written_151"][name]["balanced_accuracy"],
            entry["python"]["balanced_accuracy"], entry["javascript"]["balanced_accuracy"], entry["java"]["balanced_accuracy"], entry["cpp"]["balanced_accuracy"]), flush=True)
    with open(OUT, "w") as f:
        json.dump(result, f, indent=2)


if __name__ == "__main__":
    main()
