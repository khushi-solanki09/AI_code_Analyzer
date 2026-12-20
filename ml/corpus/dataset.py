"""Load the built corpus (see ml/corpus/build.py) as (code, label, repo, language)."""

import json
import os

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "corpus.jsonl")


def load(path=DATA):
    """Label 1 = Good Code (no finding), 0 = Needs Improvement (any finding)."""
    if not os.path.exists(path):
        raise FileNotFoundError("Corpus not built yet. Run: python -m ml.corpus.build")
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            r["label"] = 0 if sum(r["findings"].values()) else 1
            rows.append(r)
    return rows
