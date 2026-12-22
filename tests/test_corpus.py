"""Tests for the corpus builder pieces that need no network."""

import ast
import json

import pytest

from ml.corpus import build
from ml.corpus.dataset import load

METHODS = '''
class A:
    def one(self, x):
        if x:
            return 1
        return 2

    def two(self, y):
        total = 0
        for i in y:
            total += i
        return total
'''


def test_python_methods_are_dedented_and_parse():
    found = list(build.python_snippets(METHODS * 1))
    assert found, "expected snippets"
    for code in found:
        ast.parse(code)  # would raise on stray indentation


def test_size_filter_drops_tiny_and_huge(tmp_path):
    f = tmp_path / "m.py"
    f.write_text("def tiny():\n    return 1\n\n" + "def big():\n" + "    x = 1\n" * 100)
    assert list(build.snippets("python", str(f))) == []


@pytest.mark.parametrize("lang,code,expected", [
    ("javascript", "function a(x) {\n  var y = 1;\n  return x == y;\n}\n", True),
    ("javascript", "function a(x) {\n  const y = 1;\n  return x === y;\n}\n", False),
])
def test_count_findings(lang, code, expected):
    counts = build.count_findings(code, lang)
    assert counts is not None
    assert (sum(counts.values()) > 0) is expected


def test_unparseable_snippet_is_dropped():
    assert build.count_findings("def broken(:\n    pass\n", "python") is None


def test_treesitter_snippets_keep_methods(tmp_path):
    code = "class A {\n  int f(int a) {\n    int b = a + 1;\n    int c = b * 2;\n    int d = c - 1;\n    return d;\n  }\n}\n"
    out = list(build.treesitter_snippets("java", code))
    assert len(out) == 1 and out[0].startswith("int f(")


def test_dataset_label_is_any_finding(tmp_path):
    path = tmp_path / "c.jsonl"
    rows = [
        {"repo": "r", "language": "python", "code": "x", "findings": {"HIGH": 0, "MEDIUM": 0, "LOW": 1}},
        {"repo": "r", "language": "python", "code": "y", "findings": {"HIGH": 0, "MEDIUM": 0, "LOW": 0}},
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows))
    labels = [r["label"] for r in load(str(path))]
    assert labels == [0, 1]


def test_missing_corpus_gives_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="python -m ml.corpus.build"):
        load(str(tmp_path / "nope.jsonl"))


def test_cvefixes_dedupe_removes_leaks():
    import numpy as np

    from ml.evaluate_cvefixes import dedupe

    Xtr, ytr, Xte, yte = dedupe(["a", "a", "b"], np.array([0, 0, 1]), ["a", "c", "d"], np.array([1, 0, 1]))
    assert Xtr == ["a", "b"] and list(ytr) == [0, 1]
    assert Xte == ["c", "d"] and list(yte) == [0, 1]


def test_cvefixes_unlike_training_flags_only_new_code():
    from ml.evaluate_cvefixes import unlike_training

    train = ["def add(a, b):\n    return a + b\n", "def sub(a, b):\n    return a - b\n"]
    test = ["def add(a, b):\n    return a + b\n", "import subprocess\nsubprocess.call(cmd, shell=True)\n"]
    assert unlike_training(train, test) == [1]


def test_independent_helpers():
    from ml.evaluate_independent import short_name, strip_fence

    assert strip_fence("```python\nx = 1\n```") == "x = 1"
    assert short_name("Improper Neutralization of Special Elements used in an SQL Command (“SQL Injection”)") == "SQL Injection"
    assert short_name("safe") == "safe"


def test_hybrid_features_counts_findings_and_metrics():
    from ml.hybrid_features import extract, feature_names

    vec = dict(zip(feature_names(), extract("import os\nx = eval(input())\nprint(x)\n", "Python"), strict=True))
    assert vec["n_findings"] >= 1 and vec["sev_HIGH"] >= 1
    assert vec["metric_total_lines"] >= 3
    clean = dict(zip(feature_names(), extract("def add(a, b):\n    return a + b\n", "Python"), strict=True))
    assert clean["sev_HIGH"] == 0
