"""Automatic fixes: exact before/after output, safety checks and the /fix endpoint."""

import ast

import pytest

from app import app
from ml.autofix import FIXERS, autofix
from ml.bug_detector import detect_bugs


def fixed(code, **kw):
    r = autofix(code, **kw)
    ast.parse(r["fixed_code"])  # every result must still be valid Python
    return r


# (name, before, after, rule id the fix is reported under)
CASES = [
    ("eval to literal_eval", "x = eval(s)\n", "import ast\nx = ast.literal_eval(s)\n", 1),
    ("bare except", "try:\n    f()\nexcept:\n    g()\n", "try:\n    f()\nexcept Exception:\n    g()\n", 9),
    ("== None", "if a == None:\n    go()\n", "if a is None:\n    go()\n", 21),
    ("!= None", "if a != None:\n    go()\n", "if a is not None:\n    go()\n", 21),
    ("None == a", "if None == a:\n    go()\n", "if a is None:\n    go()\n", 21),
    ("== True", "if ready == True:\n    go()\n", "if ready:\n    go()\n", 22),
    ("== False", "if ready == False:\n    go()\n", "if not ready:\n    go()\n", 23),
    ("type compare", "if type(a) == int:\n    go()\n", "if isinstance(a, int):\n    go()\n", 30),
    ("type not-equal", "if type(a) != str:\n    go()\n", "if not isinstance(a, str):\n    go()\n", 30),
    ("elif True", "if a:\n    x()\nelif True:\n    y()\n", "if a:\n    x()\nelse:\n    y()\n", 45),
    ("multi import", "import os, sys\nprint(os, sys)\n", "import os\nimport sys\nprint(os, sys)\n", 48),
    ("mutable default", "def f(a, b=[]):\n    b.append(a)\n    return b\n",
     "def f(a, b=None):\n    if b is None:\n        b = []\n    b.append(a)\n    return b\n", 68),
    ("mutable default after docstring", 'def f(b={}):\n    """doc"""\n    return b\n',
     'def f(b=None):\n    """doc"""\n    if b is None:\n        b = {}\n    return b\n', 68),
    ("is literal", "if n is 'a':\n    go()\n", "if n == 'a':\n    go()\n", 76),
    ("is not literal", "if n is not 5:\n    go()\n", "if n != 5:\n    go()\n", 76),
    ("shorthand", "x = 1\nx = x + 2\n", "x = 1\nx += 2\n", 28),
    ("hardcoded password", 'password = "abc"\n', 'import os\npassword = os.environ.get("PASSWORD")\n', 3),
    ("hardcoded keyword secret", 'connect(password="abc")\n', 'import os\nconnect(password=os.environ.get("PASSWORD"))\n', 3),
    ("hardcoded secret", 'secret = "abc"\n', 'import os\nsecret = os.environ.get("SECRET")\n', 4),
    ("hardcoded api key", 'api_key = "abc"\n', 'import os\napi_key = os.environ.get("API_KEY")\n', 5),
    ("assert tuple", "assert (x > 0, 'positive')\n", "assert x > 0, 'positive'\n", 75),
    ("unused import", "import json\nx = 1\n", "x = 1\n", 70),
    ("partly unused from-import", "from typing import List, Dict\nx: List = []\n", "from typing import List\nx: List = []\n", 70),
    ("yaml load", "import yaml\nd = input()\nyaml.load(d)\n", "import yaml\nd = input()\nyaml.safe_load(d)\n", 84),
]


@pytest.mark.parametrize("name,before,after,rule", CASES, ids=[c[0] for c in CASES])
def test_fix_output(name, before, after, rule):
    r = fixed(before, rule_ids=[rule])
    assert r["fixed_code"] == after
    assert [a["rule_id"] for a in r["applied"]][:1] == [rule]


@pytest.mark.parametrize("name,before,after,rule", CASES, ids=[c[0] for c in CASES])
def test_fix_removes_the_finding_and_is_idempotent(name, before, after, rule):
    r = fixed(before)
    assert not [b for b in detect_bugs(r["fixed_code"], "Python") if b["rule_id"] == rule]
    again = autofix(r["fixed_code"])
    assert again["applied"] == [] and again["fixed_code"] == r["fixed_code"]


def test_every_fixer_has_a_case():
    assert set(FIXERS) <= {c[3] for c in CASES}


def test_untouched_code_keeps_comments_and_formatting():
    before = "# keep me\nx   =   1  # trailing\nif a == None:   # why\n    pass\n"
    after = fixed(before)["fixed_code"]
    assert after == "# keep me\nx   =   1  # trailing\nif a is None:   # why\n    pass\n"


def test_fixes_are_reported_at_the_original_line_numbers():
    code = "import os, sys\nimport json\n\ndef f(a, b=[]):\n    if a == None:\n        return eval(a)\n    return sys.argv\n"
    r = fixed(code)
    by_rule = {a["rule_id"]: a["line"] for a in r["applied"]}
    assert by_rule[48] == 1 and by_rule[70] in (1, 2) and by_rule[68] == 4 and by_rule[21] == 5 and by_rule[1] == 6


def test_diff_is_a_unified_diff():
    r = fixed("if a == None:\n    pass\n")
    assert r["diff"].startswith("--- original.py\n+++ fixed.py\n")
    assert "-if a == None:" in r["diff"] and "+if a is None:" in r["diff"]


def test_no_changes_means_empty_diff():
    r = fixed("x = 1\n")
    assert r["diff"] == "" and r["applied"] == [] and r["fixed_code"] == "x = 1\n"


def test_import_is_not_duplicated():
    r = fixed("import ast\nx = eval(s)\n")
    assert r["fixed_code"].count("import ast") == 1


def test_import_goes_after_docstring_and_future_imports():
    r = fixed('"""doc"""\nfrom __future__ import annotations\nx = eval(s)\n')
    assert r["fixed_code"].split("\n")[:3] == ['"""doc"""', "from __future__ import annotations", "import ast"]


def test_unfixable_syntax_error_is_reported_not_raised():
    r = autofix("def f(:\n")
    assert r["applied"] == [] and "does not parse" in r["error"]


def test_rule_ids_limit_what_is_fixed():
    r = fixed("x = eval(s)\nif a == None:\n    pass\n", rule_ids=[21])
    assert "eval(s)" in r["fixed_code"] and "a is None" in r["fixed_code"]


def test_fix_that_would_not_reduce_findings_is_skipped(monkeypatch):
    # a fixer that returns the code unchanged must not be counted as applied
    monkeypatch.setitem(FIXERS, 21, lambda src, line: (src.text, "noop", set()))
    r = autofix("if a == None:\n    pass\n", rule_ids=[21])
    assert r["applied"] == [] and r["skipped"]


def test_fix_that_breaks_syntax_is_skipped(monkeypatch):
    monkeypatch.setitem(FIXERS, 21, lambda src, line: ("if a ==:\n", "broken", set()))
    r = autofix("if a == None:\n    pass\n", rule_ids=[21])
    assert r["applied"] == [] and r["fixed_code"] == "if a == None:\n    pass\n"


def test_semantics_unsafe_cases_are_left_alone():
    # an expression operand could change meaning: only simple operands are rewritten
    code = "if (a + b) == True:\n    pass\n"
    assert fixed(code)["fixed_code"] == code
    code2 = "def f(a=[]): return a\n"     # one-line function has no room for a guard
    assert fixed(code2)["fixed_code"] == code2
    code3 = "try:\n    import json\nexcept ImportError:\n    json = None\n"
    assert fixed(code3)["fixed_code"] == code3  # availability check, not an unused import


def test_never_increases_high_severity_findings():
    code = (
        "import os, sys, json\n"
        "password = 'x'\napi_key = 'y'\n"
        "def f(a, b=[], c={}):\n"
        "    try:\n        v = eval(a)\n    except:\n        pass\n"
        "    if a == None or b == True or type(c) == dict:\n        return v\n"
        "    return sys.argv\n"
    )
    before = sum(1 for b in detect_bugs(code, "Python") if b["severity"] == "HIGH")
    r = fixed(code)
    after = sum(1 for b in detect_bugs(r["fixed_code"], "Python") if b["severity"] == "HIGH")
    assert after < before


def test_non_ascii_source_is_edited_in_the_right_place():
    r = fixed("s = 'héllo ✓'\nif a == None:\n    pass\n")
    assert r["fixed_code"] == "s = 'héllo ✓'\nif a is None:\n    pass\n"
    r = fixed("print('✓✓'); x = eval(s)\n")
    assert "ast.literal_eval(s)" in r["fixed_code"]


def test_crlf_input_is_handled():
    assert fixed("if a == None:\r\n    pass\r\n")["fixed_code"] == "if a is None:\n    pass\n"


# ── endpoint ──────────────────────────────────────────────────────────

@pytest.fixture()
def client():
    return app.test_client()


def test_fix_endpoint(client):
    r = client.post("/fix", json={"code": "if a == None:\n    pass\n", "language": "Python"})
    body = r.get_json()
    assert r.status_code == 200
    assert body["fixed_code"] == "if a is None:\n    pass\n" and "+if a is None:" in body["diff"]
    assert body["applied"][0]["rule_id"] == 21 and body["language"] == "Python"


def test_fix_endpoint_rejects_other_languages_and_bad_input(client):
    assert client.post("/fix", json={"code": "var x;", "language": "JavaScript"}).status_code == 400
    assert client.post("/fix", json={"code": ""}).status_code == 400
    assert client.post("/fix", json={"language": "Python"}).status_code == 400
    assert client.post("/fix", data="nope", content_type="application/json").status_code == 400
    assert client.get("/fix").status_code == 405


def test_fix_endpoint_is_rate_limited():
    from app import create_app
    c = create_app(analyze_limit="2 per minute", rate_limit_enabled=True).test_client()
    codes = [c.post("/fix", json={"code": "x = 1"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
