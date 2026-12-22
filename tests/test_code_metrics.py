"""Cyclomatic, cognitive, Halstead and maintainability metrics."""

import pytest

from ml.code_metrics import compute, maintainability_index, mi_rank
from ml.complexity import analyze_complexity


def func(code, lang="python", name=None):
    m = compute(code, lang, max(1, len(code.splitlines())))
    fs = m["functions"]
    return next(f for f in fs if name is None or f["name"] == name)


# ── cyclomatic ────────────────────────────────────────────────────────

@pytest.mark.parametrize("body,expected", [
    ("return 1", 1),
    ("if a:\n        return 1\n    return 2", 2),
    ("if a and b:\n        return 1\n    return 2", 3),
    ("if a or b or c:\n        return 1\n    return 2", 4),
    ("for i in a:\n        pass", 2),
    ("while a:\n        a -= 1", 2),
    ("try:\n        pass\n    except A:\n        pass\n    except B:\n        pass", 3),
    ("return 1 if a else 2", 2),
    ("return [x for x in a if x]", 3),
    ("if a:\n        pass\n    elif b:\n        pass\n    else:\n        pass", 3),
])
def test_python_cyclomatic(body, expected):
    assert func("def f(a, b=1, c=2):\n    %s\n" % body)["cyclomatic"] == expected


def test_match_cases_count_but_wildcard_does_not():
    code = "def f(x):\n    match x:\n        case 1:\n            pass\n        case 2:\n            pass\n        case _:\n            pass\n"
    assert func(code)["cyclomatic"] == 3


def test_nested_function_is_not_added_to_its_parent():
    code = "def outer(a):\n    def inner(b):\n        if b:\n            return 1\n        return 2\n    return inner(a)\n"
    assert func(code, name="outer")["cyclomatic"] == 1
    assert func(code, name="inner")["cyclomatic"] == 2


def test_file_cyclomatic_counts_everything():
    code = "if x:\n    pass\ndef f(a):\n    if a:\n        pass\n"
    assert compute(code, "python", 5)["cyclomatic"] == 3


# ── cognitive ─────────────────────────────────────────────────────────

def test_cognitive_flat_vs_nested():
    flat = "def f(a, b):\n    if a:\n        pass\n    if b:\n        pass\n"
    nested = "def f(a, b):\n    if a:\n        if b:\n            pass\n"
    assert func(flat)["cognitive"] == 2
    assert func(nested)["cognitive"] == 3          # 1 + (1 + 1 for nesting)


def test_cognitive_elif_else_and_boolean_sequences():
    code = "def f(a, b, c):\n    if a and b and c:\n        pass\n    elif a or b:\n        pass\n    else:\n        pass\n"
    # if +1, one 'and' sequence +1, elif +1, 'or' +1, else +1
    assert func(code)["cognitive"] == 5


def test_cognitive_mixed_operators_count_each_sequence():
    assert func("def f(a, b, c):\n    return a and b or c\n")["cognitive"] == 2


def test_cognitive_nesting_through_loops_and_except():
    code = "def f(xs):\n    for x in xs:\n        while x:\n            try:\n                pass\n            except E:\n                pass\n"
    # for 1, while 1+1, except 1+2
    assert func(code)["cognitive"] == 1 + 2 + 3


def test_cognitive_recursion_adds_one():
    assert func("def f(n):\n    return f(n - 1) if n else 0\n")["cognitive"] == 2


def test_cognitive_penalises_deep_nesting_more_than_cyclomatic():
    deep = "def f(a):\n    if a:\n        if a:\n            if a:\n                if a:\n                    pass\n"
    f = func(deep)
    assert f["cyclomatic"] == 5 and f["cognitive"] == 1 + 2 + 3 + 4


# ── other languages ───────────────────────────────────────────────────

JS = "function f(a, b) { if (a && b) { for (;;) { if (a || b) { x(); } } } else if (a) { } else { y(); } return a ? 1 : 2; }"
JAVA = ("class A { int f(int a, int b) { if (a > 0 && b > 0) { for (int i : xs) { if (i > 1) { } } } else if (a < 0) { } "
        "else { } switch (a) { case 1: break; case 2: break; default: break; } try { } catch (Exception e) { } return a > 0 ? 1 : 2; } }")
CPP = "int f(int a, int b) { if (a && b) { for (int i = 0; i < 3; i++) { if (i) { } } } else if (a) { } else { } switch (a) { case 1: break; default: break; } return a ? 1 : 2; }"


def test_javascript_metrics():
    f = func(JS, "javascript")
    assert f["name"] == "f" and f["cyclomatic"] == 8 and f["cognitive"] == 11


def test_java_metrics():
    f = func(JAVA, "java")
    assert f["name"] == "f" and f["cyclomatic"] == 10


def test_cpp_metrics():
    f = func(CPP, "cpp")
    assert f["name"] == "f" and f["cyclomatic"] == 8


def test_javascript_arrow_function_is_named_and_function_keyword_is_not_a_function():
    names = [f["name"] for f in compute("const g = (y) => { if (y) {} };\nfunction h() {}", "javascript", 2)["functions"]]
    assert sorted(names) == ["g", "h"]


def test_switch_default_is_not_a_path():
    js = "function f(a) { switch (a) { case 1: break; default: break; } }"
    assert func(js, "javascript")["cyclomatic"] == 2


def test_syntax_error_and_sql_have_no_metrics():
    assert compute("def f(:\n", "python", 1) is None
    assert compute("function f( {", "javascript", 1) is None
    assert compute("SELECT 1", "sql", 1) is None


# ── Halstead and maintainability index ────────────────────────────────

def test_halstead_numbers_are_consistent():
    h = compute("def f(a, b):\n    return a + b * 2\n", "python", 2)["halstead"]
    assert h["length"] > 0 and h["volume"] > 0 and h["effort"] == pytest.approx(h["volume"] * h["difficulty"], rel=0.01)


def test_maintainability_drops_as_code_gets_worse():
    simple = compute("def f(a):\n    return a + 1\n", "python", 2)["maintainability_index"]
    messy_src = "def f(a, b):\n" + "".join("    if a > %d and b < %d:\n        a = a * %d + b\n" % (i, i, i) for i in range(60))
    messy = compute(messy_src, "python", 121)["maintainability_index"]
    assert 0 <= messy < simple <= 100


def test_maintainability_formula_and_bands():
    assert maintainability_index(1, 1, 0) == 100.0
    assert maintainability_index(10 ** 9, 500, 5000) == 0.0
    assert mi_rank(25) == "good" and mi_rank(15) == "moderate" and mi_rank(5) == "poor"


# ── integration with analyze_complexity ───────────────────────────────

def test_analyze_complexity_reports_standard_metrics():
    r = analyze_complexity("def f(a):\n    if a:\n        return 1\n    return 2\n", "Python")
    assert r["cyclomatic"] == 2 and r["cognitive"] == 1
    assert r["maintainability_rank"] in ("good", "moderate", "poor")
    assert r["hotspots"][0]["name"] == "f"


def test_analyze_complexity_metrics_are_none_when_unavailable():
    for code, lang in (("SELECT 1;", "SQL"), ("def f(:\n", "Python")):
        r = analyze_complexity(code, lang)
        assert r["cyclomatic"] is None and r["hotspots"] == []


def test_hotspots_are_ranked_by_cognitive_complexity():
    code = "def easy():\n    return 1\ndef hard(a):\n    if a:\n        if a:\n            return 1\n    return 2\n"
    assert [h["name"] for h in analyze_complexity(code, "Python")["hotspots"]] == ["hard", "easy"]


def test_endpoint_includes_the_new_fields():
    from app import app
    c = app.test_client()
    body = c.post("/analyze", json={"code": "def f(a):\n    return a\n"}).get_json()
    assert "cyclomatic" in body["complexity"]
    off = c.post("/analyze", json={"code": "x = 1", "run_complex": False}).get_json()
    assert off["complexity"]["cyclomatic"] is None
