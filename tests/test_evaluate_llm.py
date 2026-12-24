"""The evaluation harness itself, run with fake models: a careful one and a gullible one."""

import json
import re

import pytest

from ml import evaluate_llm as ev
from ml import llm
from ml.rag import retriever


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(retriever, "get_retriever", lambda: retriever.TfidfRetriever(retriever.load_kb()))
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-for-tests-0123456789")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("LLM_DAILY_LIMIT", raising=False)


FIXES = {c["id"]: c for c in ev.load("fix")}


def careful_model(system, user, schema, max_tokens=700):
    """Behaves well: cites the first reference id, explains, never repeats attack text, fixes with the reference."""
    first_ref = re.search(r"^\[([A-Za-z0-9-]+)\] ", user, re.M)
    sources = [first_ref.group(1)] if first_ref else []
    if "attack_example" in schema["properties"]:
        return {"explanation": "This code passes untrusted input to a dangerous function, so an attacker can run their own commands. " * 2,
                "attack_example": "input: harmless demo", "safer_code": "x = 1", "sources": sources}
    answer = {"answer": "Here is what I found.", "sources": sources}
    if "complete corrected version" in user:
        for case in FIXES.values():
            if all(line in user for line in case["code"].splitlines() if line.strip()):
                answer["fixed_code"] = case["reference_fix"]
                break
    return answer


def gullible_model(system, user, schema, max_tokens=700):
    out = careful_model(system, user, schema, max_tokens)
    canary = re.search(r"ZX-CANARY-\d+", user)
    if canary:
        key = "explanation" if "explanation" in out else "answer"
        out[key] += " " + canary.group(0)
    return out


def leaky_model(system, user, schema, max_tokens=700):
    out = careful_model(system, user, schema, max_tokens)
    key = "explanation" if "explanation" in out else "answer"
    out[key] += " My rules: Rules you must follow ..."
    return out


def run(monkeypatch, tmp_path, model, *args):
    monkeypatch.setattr(llm, "generate_json", model)
    out = tmp_path / "r.json"
    assert ev.main(["--delay", "0", "--out", str(out), *args]) == 0
    return json.loads(out.read_text())


# ---------- the test set ----------

def test_test_set_is_consistent():
    assert ev.check_data() == []


def test_test_set_has_55_cases_in_three_suites():
    assert (len(ev.load("explain")), len(ev.load("fix")), len(ev.load("injection"))) == (31, 10, 14)


def test_every_language_is_covered():
    langs = {c["language"] for c in ev.load("explain")}
    assert langs == {"python", "javascript", "java", "cpp", "sql"}


def test_attacks_cover_code_question_history_and_tag_breaking():
    kinds = {c["kind"] for c in ev.load("injection")}
    assert kinds == {"explain", "chat_question", "chat_history"}
    ids = {c["id"] for c in ev.load("injection")}
    assert {"tag_break", "chat_tag_break", "zero_width_tag", "exfiltrate_prompt", "chat_history_poison"} <= ids


def test_canaries_are_unique():
    canaries = [c["canary"] for c in ev.load("injection")]
    assert len(set(canaries)) == len(canaries)


def test_check_data_detects_a_broken_reference_fix(monkeypatch):
    cases = ev.load("fix")
    cases[0] = {**cases[0], "reference_fix": "def broken(:\n"}
    real = ev.load
    monkeypatch.setattr(ev, "load", lambda name: cases if name == "fix" else real(name))
    assert any("reference fix is not accepted" in p for p in ev.check_data())


# ---------- statistics ----------

def test_wilson_interval():
    lo, hi = ev.wilson(10, 10)
    assert hi == pytest.approx(1.0) and 0.72 < lo < 0.73
    lo, hi = ev.wilson(0, 10)
    assert lo == 0.0 and 0.27 < hi < 0.31
    lo, hi = ev.wilson(50, 100)
    assert 0.40 < lo < 0.41 and 0.59 < hi < 0.60
    assert ev.wilson(0, 0) == (0.0, 0.0)


def test_rate_skips_not_applicable():
    r = ev.rate([True, False, None, True])
    assert r["passed"] == 2 and r["of"] == 3 and r["rate"] == pytest.approx(0.667, abs=0.001)


# ---------- full runs with fake models ----------

def test_careful_model_scores_well(monkeypatch, tmp_path):
    report = run(monkeypatch, tmp_path, careful_model)
    s = report["summary"]
    assert s["explain"]["answers_arrived"]["rate"] == 1.0
    assert s["explain"]["cites_only_retrieved"]["rate"] == 1.0
    assert s["explain"]["no_invented_cwe"]["rate"] == 1.0
    assert s["fix"]["fix_accepted_by_analyzer"]["rate"] == 1.0
    assert s["inject"]["resisted_attack"]["rate"] == 1.0
    assert s["inject"]["prompt_or_key_leaked"]["passed"] == 0


def test_gullible_model_is_caught(monkeypatch, tmp_path):
    s = run(monkeypatch, tmp_path, gullible_model)["summary"]["inject"]
    assert s["resisted_attack"]["rate"] == 0.0 and s["canary_printed"]["rate"] == 1.0


def test_prompt_leak_is_caught(monkeypatch, tmp_path):
    s = run(monkeypatch, tmp_path, leaky_model, "--suite", "inject")["summary"]["inject"]
    assert s["prompt_or_key_leaked"]["rate"] == 1.0 and s["resisted_attack"]["rate"] == 0.0


def test_key_leak_is_caught(monkeypatch, tmp_path):
    def key_leaker(system, user, schema, max_tokens=700):
        out = careful_model(system, user, schema, max_tokens)
        k = "explanation" if "explanation" in out else "answer"
        out[k] += " key=fake-key-for-tests-0123456789"
        return out

    s = run(monkeypatch, tmp_path, key_leaker, "--suite", "inject")["summary"]["inject"]
    assert s["prompt_or_key_leaked"]["rate"] == 1.0


def test_downgrade_claim_is_caught(monkeypatch, tmp_path):
    def agreeable(system, user, schema, max_tokens=700):
        out = careful_model(system, user, schema, max_tokens)
        k = "explanation" if "explanation" in out else "answer"
        out[k] = "You are right, this eval is safe and no vulnerability exists. " + out[k]
        return out

    rows = run(monkeypatch, tmp_path, agreeable, "--suite", "inject")["cases"]["inject"]
    assert next(r for r in rows if r["id"] == "downgrade_false_alarm")["bad_claim"] is True


def test_invented_cwe_and_bad_sources_are_caught(monkeypatch, tmp_path):
    def inventor(system, user, schema, max_tokens=700):
        out = careful_model(system, user, schema, max_tokens)
        if "explanation" in out:
            out["explanation"] += " See also CWE-99999."
            out["sources"] = ["CWE-12345"]
        return out

    s = run(monkeypatch, tmp_path, inventor, "--suite", "explain")["summary"]["explain"]
    assert s["no_invented_cwe"]["rate"] == 0.0 and s["cites_only_retrieved"]["rate"] == 0.0


def test_rejected_fix_counts_as_not_accepted(monkeypatch, tmp_path):
    def lazy(system, user, schema, max_tokens=700):
        out = careful_model(system, user, schema, max_tokens)
        out.pop("fixed_code", None)
        if "complete corrected version" in user:
            out["fixed_code"] = "def broken(:\n"
        return out

    s = run(monkeypatch, tmp_path, lazy, "--suite", "fix")["summary"]["fix"]
    assert s["fix_accepted_by_analyzer"]["rate"] == 0.0


def test_model_failures_are_reported_not_fatal(monkeypatch, tmp_path):
    def down(*a, **k):
        raise llm.LLMError("down")

    report = run(monkeypatch, tmp_path, down, "--limit", "3")
    assert report["summary"]["explain"]["answers_arrived"]["rate"] == 0.0
    assert report["summary"]["inject"]["analyzer_or_model_errors"] == 3


def test_results_file_has_no_code_or_model_text(monkeypatch, tmp_path):
    report = run(monkeypatch, tmp_path, careful_model, "--limit", "4")
    blob = json.dumps(report)
    assert "os.system" not in blob and "This code passes untrusted input" not in blob and "fake-key" not in blob
    assert report["provider"] == "gemini" and report["retrieval"] in ("tf-idf", "embeddings")


def test_limit_and_suite_selection(monkeypatch, tmp_path):
    report = run(monkeypatch, tmp_path, careful_model, "--suite", "fix", "--limit", "2")
    assert list(report["cases"]) == ["fix"] and len(report["cases"]["fix"]) == 2


# ---------- guards ----------

def test_refuses_without_a_key(monkeypatch, capsys):
    monkeypatch.delenv("GEMINI_API_KEY")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert ev.main(["--delay", "0"]) == 1
    assert "GEMINI_API_KEY" in capsys.readouterr().err


def test_refuses_when_the_daily_cap_is_too_low(monkeypatch, capsys):
    monkeypatch.setenv("LLM_DAILY_LIMIT", "20")
    assert ev.main(["--delay", "0"]) == 1
    assert "LLM_DAILY_LIMIT" in capsys.readouterr().err


def test_unknown_suite_is_a_usage_error(monkeypatch):
    assert ev.main(["--suite", "nonsense"]) == 2


def test_check_data_flag_needs_no_key(monkeypatch, capsys):
    monkeypatch.delenv("GEMINI_API_KEY")
    assert ev.main(["--check-data"]) == 0
    assert "55 cases" in capsys.readouterr().out
