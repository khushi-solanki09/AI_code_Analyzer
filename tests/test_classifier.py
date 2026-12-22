import json
import os

import pytest

from ml.classifier import classify_code, expected_accuracy, model_card, training_data

ROOT = os.path.dirname(os.path.dirname(__file__))


def test_reference_set_size_matches_docs():
    X, y = training_data()
    assert len(X) == 151 and sum(y) == 88


def test_model_card_matches_the_saved_models():
    card = model_card()
    assert card is not None, "run python -m ml.train_classifier"
    assert set(card["languages"]) == {"Python", "JavaScript", "Java", "C++"}
    for lang, info in card["languages"].items():
        assert info["validated_on_real_code"] == (lang in ("Python", "C++"))
        assert expected_accuracy(lang) is not None and 50 < expected_accuracy(lang) <= 100


def test_card_records_that_synthetic_training_does_not_transfer():
    transfer = model_card()["synthetic_to_real_transfer_balanced_accuracy"]
    assert transfer and all(v < 60 for v in transfer.values())


@pytest.mark.parametrize("lang", ["Python", "JavaScript", "Java", "C++"])
def test_output_shape(lang):
    r = classify_code("x = 1\n", lang)
    assert set(r) == {"verdict", "confidence", "risk_score", "language", "expected_accuracy", "validated_on_real_code", "note"}
    assert r["verdict"] in ("Likely Vulnerable", "Likely Safe") and 0 <= r["risk_score"] <= 100 and 50 <= r["confidence"] <= 100


def test_unsupported_language_is_reported_not_guessed():
    r = classify_code("SELECT 1;", "SQL")
    assert r["verdict"] == "N/A" and "Python" in r["note"]


def test_risk_score_is_a_probability_that_sums_with_confidence():
    r = classify_code("import os\nos.system(input())\n", "Python")
    assert r["confidence"] == max(r["risk_score"], round(100 - r["risk_score"], 1)) or abs(r["confidence"] - max(r["risk_score"], 100 - r["risk_score"])) < 0.2


def test_missing_model_file_degrades_gracefully(monkeypatch):
    import ml.classifier as c
    monkeypatch.setattr(c, "_state", {"models": None, "card": None})
    assert c.classify_code("x = 1", "Python")["verdict"] == "N/A"


def test_legacy_metrics_file_still_describes_the_reference_set():
    with open(os.path.join(ROOT, "ml", "metrics.json")) as f:
        assert json.load(f)["samples"] == 151
