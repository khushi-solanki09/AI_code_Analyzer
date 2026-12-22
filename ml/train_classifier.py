"""Train the classifier the app ships.

    python -m ml.train_classifier        (needs the datasets in ml/corpus/data/hf/, see evaluate_independent.py)

One character n-gram TF-IDF + logistic regression model, trained on the TRAINING
parts of the independent datasets (Python, JavaScript, Java, C/C++). The test
parts stay untouched, so the accuracies written to the model card are honest
held-out numbers.

Writes ml/model/classifier.joblib and ml/model/model_card.json
"""

import datetime
import json
import os

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from ml.evaluate_corpus import scores
from ml.evaluate_cvefixes import unlike_training
from ml.evaluate_models import datasets

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model")
SOURCES = {
    "synthetic_python": ("lemon42-ai/Code_Vulnerability_Labeled_Dataset", "Apache-2.0", "AI-written"),
    "synthetic_javascript": ("lemon42-ai/Code_Vulnerability_Labeled_Dataset", "Apache-2.0", "AI-written"),
    "synthetic_java": ("lemon42-ai/Code_Vulnerability_Labeled_Dataset", "Apache-2.0", "AI-written"),
    "synthetic_c++": ("lemon42-ai/Code_Vulnerability_Labeled_Dataset", "Apache-2.0", "AI-written"),
    "cvefixes_python": ("DetectVul/CVEFixes", "see dataset page", "real code, labelled from CVE fixes"),
    "devign_c": ("DetectVul/devign", "see dataset page", "real C code, labelled from fixes"),
    "java_small": ("maddyrucos/code_vulnerability_java", "see dataset page", "provenance unknown"),
}
LANGUAGE_OF = {"synthetic_python": "Python", "cvefixes_python": "Python", "synthetic_javascript": "JavaScript",
               "synthetic_java": "Java", "java_small": "Java", "synthetic_c++": "C++", "devign_c": "C++"}


def make_model():
    return make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=30000, sublinear_tf=True),
                         LogisticRegression(max_iter=3000, class_weight="balanced"))


# Which datasets each language model is trained on. Real-code data only where it exists: a model
# trained on AI-written samples scores at chance on real code (measured below).
TRAIN_ON = {
    "Python": ["cvefixes_python"],
    "C++": ["devign_c"],
    "Java": ["synthetic_java", "java_small"],
    "JavaScript": ["synthetic_javascript"],
}
VALIDATED_ON_REAL_CODE = {"Python": True, "C++": True, "Java": False, "JavaScript": False}


def main():
    data = datasets()
    models, held_out, transfer = {}, {}, {}
    for lang, names in TRAIN_ON.items():
        Xtr = [c for n in names for c in data[n][0]]
        ytr = np.concatenate([data[n][1] for n in names])
        model = make_model().fit(Xtr, ytr)
        models[lang] = model
        for n in names:
            Xte, yte = data[n][2], data[n][3]
            strict = unlike_training(Xtr, Xte)
            pred = model.predict(Xte)
            sc = scores(yte, pred)
            held_out[lang + " / " + n] = {
                "trained_on": names, "train_functions": len(Xtr), "test_functions": len(Xte), "strict_test_functions": len(strict),
                "balanced_accuracy": sc["balanced_accuracy"],
                "balanced_accuracy_strict": scores(yte[strict], pred[strict])["balanced_accuracy"] if strict else None,
                "vulnerable_recall": sc["needs_improvement"]["recall"], "vulnerable_precision": sc["needs_improvement"]["precision"]}
            print("%-12s test on %-18s balanced accuracy %5.1f (strict %s)" % (lang, n, sc["balanced_accuracy"], held_out[lang + " / " + n]["balanced_accuracy_strict"]), flush=True)
    # does AI-written training data transfer to real code?
    for lang, synth, real in (("Python", "synthetic_python", "cvefixes_python"), ("C++", "synthetic_c++", "devign_c")):
        m = make_model().fit(data[synth][0], data[synth][1])
        transfer["%s: trained on %s, tested on %s" % (lang, synth, real)] = scores(data[real][3], m.predict(data[real][2]))["balanced_accuracy"]
    print("transfer synthetic -> real:", transfer)

    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(models, os.path.join(MODEL_DIR, "classifier.joblib"), compress=3)
    card = {
        "task": "Does this function look like known-vulnerable code? (0 = vulnerable, 1 = safe). One model per language.",
        "model": "character 3-5-gram TF-IDF (30,000 features) + logistic regression, balanced class weights",
        "trained_at": datetime.date.today().isoformat(),
        "scikit_learn_version": sklearn.__version__,
        "languages": {lang: {"trained_on": names, "validated_on_real_code": VALIDATED_ON_REAL_CODE[lang]} for lang, names in TRAIN_ON.items()},
        "training_sources": {n: {"dataset": SOURCES[n][0], "license": SOURCES[n][1], "nature": SOURCES[n][2], "functions": len(data[n][0])} for n in sorted({n for v in TRAIN_ON.values() for n in v})},
        "held_out": held_out,
        "synthetic_to_real_transfer_balanced_accuracy": transfer,
        "limits": [
            "Python and C/C++ are tested on real code (about 77% and 62%); JavaScript and Java only on AI-written samples, so their real-world accuracy is unknown.",
            "A model trained on AI-written samples scores about 50% (chance) on real code, so synthetic scores should not be read as real-world accuracy.",
            "It reads only the text of the snippet; the rule engine and the taint analysis remain the main detectors.",
            "SQL is not covered.",
        ],
    }
    with open(os.path.join(MODEL_DIR, "model_card.json"), "w") as f:
        json.dump(card, f, indent=2, default=float)
    print("saved; model file %.0f KB" % (os.path.getsize(os.path.join(MODEL_DIR, "classifier.joblib")) / 1024))


if __name__ == "__main__":
    main()
