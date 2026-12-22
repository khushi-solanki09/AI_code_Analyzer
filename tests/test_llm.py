"""LLM client tests. No network: the transport is replaced by a fake."""

import logging
import urllib.error

import pytest

from ml import llm

SCHEMA = {"type": "object", "required": ["summary", "severity"],
          "properties": {"summary": {"type": "string", "maxLength": 50},
                         "severity": {"type": "string", "enum": ["low", "high"]},
                         "steps": {"type": "array", "maxItems": 2, "items": {"type": "string"}}}}


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for k in ("GEMINI_API_KEY", "ANTHROPIC_API_KEY", "LLM_PROVIDER", "LLM_DAILY_LIMIT", "LLM_MAX_RETRIES"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(llm, "_sleep", lambda s: None)
    llm._budget.update(day=None, used=0)


def gemini_ok(obj):
    import json
    return 200, {"candidates": [{"content": {"parts": [{"text": json.dumps(obj)}]}}]}


def claude_ok(obj):
    return 200, {"content": [{"type": "tool_use", "name": "answer", "input": obj}]}


def test_not_available_without_a_key():
    assert llm.provider() is None and not llm.available()
    with pytest.raises(llm.LLMError, match="No AI provider"):
        llm.generate_json("s", "u", SCHEMA)


def test_provider_choice(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    assert llm.provider() == "claude"
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    assert llm.provider() == "gemini"  # Gemini first when both are set
    monkeypatch.setenv("LLM_PROVIDER", "claude")
    assert llm.provider() == "claude"
    monkeypatch.setenv("LLM_PROVIDER", "none")
    assert llm.provider() is None


def test_gemini_request_shape_and_answer(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "secret-key")
    seen = {}

    def post(url, headers, body, timeout):
        seen.update(url=url, headers=headers, body=body, timeout=timeout)
        return gemini_ok({"summary": "ok", "severity": "high", "extra": "dropped"})

    monkeypatch.setattr(llm, "_post", post)
    out = llm.generate_json("sys", "user text", SCHEMA)
    assert out == {"summary": "ok", "severity": "high"}  # extra key removed
    assert "gemini" in seen["url"] and seen["headers"]["x-goog-api-key"] == "secret-key"
    assert "secret-key" not in seen["url"]  # the key travels in a header, not in the URL
    cfg = seen["body"]["generationConfig"]
    assert cfg["responseMimeType"] == "application/json" and cfg["responseSchema"]["type"] == "OBJECT"
    assert "maxLength" not in str(cfg["responseSchema"])
    assert seen["body"]["systemInstruction"]["parts"][0]["text"] == "sys"


def test_claude_request_shape_and_answer(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k2")
    seen = {}

    def post(url, headers, body, timeout):
        seen.update(url=url, headers=headers, body=body)
        return claude_ok({"summary": "fine", "severity": "low"})

    monkeypatch.setattr(llm, "_post", post)
    assert llm.generate_json("sys", "u", SCHEMA) == {"summary": "fine", "severity": "low"}
    assert seen["headers"]["x-api-key"] == "k2" and seen["body"]["tool_choice"]["name"] == "answer"
    assert seen["body"]["tools"][0]["input_schema"] == SCHEMA


def test_retries_then_succeeds(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    calls = []

    def post(*a):
        calls.append(1)
        return (429, None) if len(calls) < 3 else gemini_ok({"summary": "ok", "severity": "low"})

    monkeypatch.setattr(llm, "_post", post)
    assert llm.generate_json("s", "u", SCHEMA)["summary"] == "ok" and len(calls) == 3


def test_gives_up_after_retries_and_does_not_retry_client_errors(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    calls = []
    monkeypatch.setattr(llm, "_post", lambda *a: calls.append(1) or (503, None))
    with pytest.raises(llm.LLMError, match="could not be reached"):
        llm.generate_json("s", "u", SCHEMA)
    assert len(calls) == 3
    calls.clear()
    monkeypatch.setattr(llm, "_post", lambda *a: calls.append(1) or (400, {"error": "bad"}))
    with pytest.raises(llm.LLMError):
        llm.generate_json("s", "u", SCHEMA)
    assert len(calls) == 1


def test_network_error_is_an_llm_error(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")

    def post(*a):
        raise urllib.error.URLError("boom")

    monkeypatch.setattr(llm, "_post", post)
    with pytest.raises(llm.LLMError, match="could not be reached"):
        llm.generate_json("s", "u", SCHEMA)


@pytest.mark.parametrize("bad", [
    {"summary": "x"},                                   # missing key
    {"summary": "x", "severity": "catastrophic"},       # not in enum
    {"summary": 5, "severity": "low"},                  # wrong type
    ["not", "an", "object"],
])
def test_invalid_answers_are_rejected(monkeypatch, bad):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(llm, "_post", lambda *a: gemini_ok(bad))
    with pytest.raises(llm.LLMError):
        llm.generate_json("s", "u", SCHEMA)


def test_non_json_and_blocked_answers(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(llm, "_post", lambda *a: (200, {"candidates": [{"content": {"parts": [{"text": "I cannot do that"}]}}]}))
    with pytest.raises(llm.LLMError, match="not valid JSON"):
        llm.generate_json("s", "u", SCHEMA)
    monkeypatch.setattr(llm, "_post", lambda *a: (200, {"promptFeedback": {"blockReason": "SAFETY"}}))
    with pytest.raises(llm.LLMError, match="no answer"):
        llm.generate_json("s", "u", SCHEMA)


def test_fenced_json_is_accepted(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    text = '```json\n{"summary": "ok", "severity": "low"}\n```'
    monkeypatch.setattr(llm, "_post", lambda *a: (200, {"candidates": [{"content": {"parts": [{"text": text}]}}]}))
    assert llm.generate_json("s", "u", SCHEMA)["severity"] == "low"


def test_strings_are_cleaned_and_capped(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(llm, "_post", lambda *a: gemini_ok({"summary": "a\x00b" + "z" * 200, "severity": "low", "steps": ["1", "2", "3"]}))
    out = llm.generate_json("s", "u", SCHEMA)
    assert "\x00" not in out["summary"] and len(out["summary"]) == 50 and out["steps"] == ["1", "2"]


def test_daily_limit(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setenv("LLM_DAILY_LIMIT", "2")
    monkeypatch.setattr(llm, "_post", lambda *a: gemini_ok({"summary": "ok", "severity": "low"}))
    llm.generate_json("s", "u", SCHEMA)
    llm.generate_json("s", "u", SCHEMA)
    with pytest.raises(llm.LLMError, match="daily limit"):
        llm.generate_json("s", "u", SCHEMA)


def test_prompts_and_keys_are_never_logged(monkeypatch, caplog):
    monkeypatch.setenv("GEMINI_API_KEY", "super-secret-key")
    monkeypatch.setattr(llm, "_post", lambda *a: gemini_ok({"summary": "ok", "severity": "low"}))
    with caplog.at_level(logging.DEBUG):
        llm.generate_json("system prompt text", "MY PRIVATE SOURCE CODE", SCHEMA)
    logged = caplog.text
    assert "MY PRIVATE SOURCE CODE" not in logged and "system prompt text" not in logged and "super-secret-key" not in logged
    assert "outcome=ok" in logged


def test_schema_must_be_an_object(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    with pytest.raises(llm.LLMError, match="object"):
        llm.generate_json("s", "u", {"type": "string"})
