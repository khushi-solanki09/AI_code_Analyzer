"""Taint tracking and the CWE / OWASP mapping."""

import pytest

from ml.bug_detector import RULES, detect_bugs


def hits(code, rule_id):
    return [b["line"] for b in detect_bugs(code, "Python") if b["rule_id"] == rule_id]


FLASK = "from flask import Flask, request, redirect\nimport os, sqlite3, subprocess, pickle\napp = Flask(__name__)\n"


def test_flow_through_variables_and_fstring():
    code = "import sqlite3\nname = input()\nq = f\"SELECT * FROM t WHERE n = '{name}'\"\nsqlite3.connect('x').cursor().execute(q)\n"
    assert hits(code, 80) == [4]


def test_flow_through_percent_format_and_concat():
    assert hits("import os\nc = input()\ncmd = 'ls %s' % c\nos.system(cmd)\n", 81) == [4]
    assert hits("import os\nc = input()\ncmd = 'ls ' + c\nos.system(cmd)\n", 81) == [4]
    assert hits("import os\nc = input()\nos.system('ls {}'.format(c))\n", 81) == [3]


def test_flow_through_tuple_unpacking_loops_and_containers():
    assert hits("x = input()\na, b = x, 1\neval(a)\n", 82) == [3]
    assert hits("xs = [input()]\nfor x in xs:\n    eval(x)\n", 82) == [3]
    assert hits("d = {}\nd['k'] = input()\neval(d['k'])\n", 82) == [3]
    assert hits("xs = [input()]\neval(''.join([y for y in xs]))\n", 82) == [2]


def test_branches_are_merged():
    code = "x = 'safe'\nif flag:\n    x = input()\neval(x)\n"
    assert hits(code, 82) == [4]


def test_reassignment_cleans_a_variable():
    assert hits("x = input()\nx = 'constant'\neval(x)\n", 82) == []


def test_flow_through_a_local_function_return():
    code = "def read():\n    return input()\ndef go():\n    eval(read())\n"
    assert hits(code, 82) == [4]


def test_flow_into_a_local_function_is_reported_at_the_sink():
    code = "import os\ndef run(c):\n    os.system(c)\nrun(input())\n"
    found = [b for b in detect_bugs(code, "Python") if b["rule_id"] == 81]
    assert [b["line"] for b in found] == [3]
    assert "run()" in found[0]["message"] and "line 4" in found[0]["message"]


def test_flow_through_two_functions():
    code = "import os\ndef inner(c):\n    os.system(c)\ndef outer(c):\n    inner(c)\nouter(input())\n"
    assert hits(code, 81) == [3]


def test_method_call_flow():
    code = "import os\nclass A:\n    def run(self, c):\n        os.system(c)\nA().run(input())\n"
    assert hits(code, 81) == [4]


def test_function_never_called_with_tainted_data_is_quiet():
    assert hits("import os\ndef run(c):\n    os.system(c)\nrun('ls')\n", 81) == []


def test_sanitizer_helper_in_between():
    code = "import os\ndef clean(c):\n    return int(c)\nos.system('x ' + str(clean(input())))\n"
    assert hits(code, 81) == []


def test_sanitizer_only_protects_its_own_sink():
    # shlex.quote protects a shell command but not a path or eval
    assert hits("import shlex\nx = shlex.quote(input())\neval(x)\n", 82) == [3]
    assert hits("import shlex, os\nx = shlex.quote(input())\nos.system(x)\n", 81) == []


def test_flask_route_parameters_are_sources():
    code = FLASK + "@app.route('/f/<name>')\ndef f(name):\n    return open(name).read()\n"
    assert hits(code, 83) == [6]


def test_flask_request_attributes_are_sources():
    code = FLASK + "@app.route('/x')\ndef x():\n    return redirect(request.args['next'])\n"
    assert hits(code, 86) == [6]


def test_import_alias_of_request():
    code = "import flask as f\nf.redirect(f.request.args['u'])\n"
    assert hits(code, 86) == [2]


def test_sys_argv_is_a_source():
    assert hits("import sys\nimport os\nos.system(sys.argv[1])\n", 81) == [3]


def test_unrelated_function_parameters_are_not_sources():
    assert hits("def f(x):\n    eval(x)\n", 82) == []


def test_yaml_safe_loader_is_quiet():
    assert hits("import yaml\nd = input()\nyaml.load(d, Loader=yaml.SafeLoader)\n", 84) == []
    assert hits("import yaml\nd = input()\nyaml.load(d)\n", 84) == [3]


def test_subprocess_shell_true_is_flagged():
    assert hits("import subprocess\nc = input()\nsubprocess.run(c, shell=True)\n", 81) == [3]


def test_untrusted_host_is_ssrf_but_fixed_host_is_not():
    assert hits("import requests\nrequests.get(input())\n", 85) == [2]
    assert hits("import requests\nrequests.get(f'https://{input()}/x')\n", 85) == [2]
    assert hits("import requests\nrequests.get(f'https://api.x.com/{input()}')\n", 85) == []


def test_finding_explains_where_the_data_came_from():
    f = [b for b in detect_bugs("x = input()\neval(x)\n", "Python") if b["rule_id"] == 82][0]
    assert "input()" in f["message"] and "line 1" in f["message"]
    assert f["engine"] == "ast"


def test_pathological_nesting_does_not_crash():
    code = "x = input()\ny = " + "(" * 300 + "x" + ")" * 300 + "\neval(y)\n"
    detect_bugs(code, "Python")
    detect_bugs("x = input()\n" + "if x:\n" + " " * 0 + "    pass\n" * 5, "Python")


def test_syntax_error_does_not_run_taint():
    assert hits("x = input(\neval(x)\n", 82) == []


# ── CWE / OWASP mapping ───────────────────────────────────────────────

def test_every_security_rule_has_a_cwe():
    for r in RULES:
        if r.category == "Security":
            assert r.cwe and r.cwe.startswith("CWE-"), r.id


def test_findings_carry_cwe_and_owasp():
    f = detect_bugs("eval(s)\n", "Python")[0]
    assert f["cwe"] == "CWE-95" and f["owasp"] == "A03:2021 Injection"


def test_non_security_findings_have_no_cwe():
    f = [b for b in detect_bugs("def f(a, b, c, d, e, f, g):\n    return a\n", "Python") if b["rule_id"] == 72][0]
    assert f["cwe"] is None and f["owasp"] is None


@pytest.mark.parametrize("rule_id,cwe", [(80, "CWE-89"), (81, "CWE-78"), (82, "CWE-95"), (83, "CWE-22"),
                                         (84, "CWE-502"), (85, "CWE-918"), (86, "CWE-601"), (87, "CWE-1336")])
def test_taint_rules_map_to_the_expected_cwe(rule_id, cwe):
    assert {r.id: r.cwe for r in RULES}[rule_id] == cwe


def test_deeply_nested_loops_finish_quickly():
    import time
    code = "x = input()\n" + "".join("    " * i + "for a%d in x:\n" % i for i in range(60)) + "    " * 60 + "eval(x)\n"
    start = time.time()
    detect_bugs(code, "Python")
    assert time.time() - start < 5


def test_loop_carried_taint_is_seen():
    code = "x = ''\nfor i in range(3):\n    eval(x)\n    x = input()\n"
    assert hits(code, 82) == [3]
