"""Command line tool and SARIF export."""

import json
import pathlib

import jsonschema
import pytest

import cli

SCHEMA = json.loads((pathlib.Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())
BAD = "import os\nos.system(input())\nx = eval(input())\n"


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "bad.py").write_text(BAD)
    (tmp_path / "src" / "ok.py").write_text("x = 1\n")
    (tmp_path / "src" / "notes.txt").write_text("os.system(x)")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("eval(x)")
    return tmp_path


def test_collect_files_filters_by_extension_and_skips_vendor_dirs(tree):
    files = cli.collect_files([str(tree)])
    assert sorted(p.split("/")[-1] for p, _ in files) == ["bad.py", "ok.py"]
    assert all(lang == "python" for _, lang in files)


def test_missing_path_is_a_usage_error(tree, capsys):
    assert cli.main([str(tree / "nope")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_text_report_and_exit_codes(tree, capsys):
    assert cli.main([str(tree)]) == 0                           # default never fails
    out = capsys.readouterr().out
    assert "bad.py:3" in out and "CWE-95" in out and "2 file(s) checked" in out
    assert cli.main([str(tree), "--fail-on", "high"]) == 1
    assert cli.main([str(tree / "src" / "ok.py"), "--fail-on", "low"]) == 0


def test_json_report(tree, capsys):
    cli.main([str(tree), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["files_checked"] == 2 and any(f["rule_id"] == 1 for f in data["findings"])


def test_sarif_is_valid_against_the_official_schema(tree, tmp_path):
    out = tmp_path / "r.sarif"
    cli.main([str(tree), "--format", "sarif", "-o", str(out)])
    doc = json.loads(out.read_text())
    jsonschema.Draft4Validator(SCHEMA).validate(doc)
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "AI Code Analyzer"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rule_ids and all(res["ruleId"] in rule_ids for res in run["results"])
    levels = {res["level"] for res in run["results"]}
    assert "error" in levels and levels <= {"error", "warning", "note"}
    loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"].endswith("bad.py") and loc["region"]["startLine"] >= 1


def test_empty_sarif_is_still_valid(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    out = tmp_path / "r.sarif"
    assert cli.main([str(tmp_path), "--format", "sarif", "-o", str(out)]) == 0
    doc = json.loads(out.read_text())
    jsonschema.Draft4Validator(SCHEMA).validate(doc)
    assert doc["runs"][0]["results"] == []


def test_big_and_unreadable_files_are_skipped_not_fatal(tmp_path, monkeypatch, capsys):
    (tmp_path / "big.py").write_text("x = 1\n" * 50000)
    monkeypatch.setattr(cli, "MAX_FILE_BYTES", 1000)
    assert cli.main([str(tmp_path)]) == 0
    assert "skipped" in capsys.readouterr().out


def test_binary_garbage_in_a_py_file_does_not_crash(tmp_path):
    (tmp_path / "junk.py").write_bytes(bytes(range(256)) * 20)
    assert cli.main([str(tmp_path)]) == 0


def test_files_are_never_executed(tmp_path):
    marker = tmp_path / "pwned"
    (tmp_path / "evil.py").write_text("open(%r, 'w').write('x')\n" % str(marker))
    cli.main([str(tmp_path)])
    assert not marker.exists()
