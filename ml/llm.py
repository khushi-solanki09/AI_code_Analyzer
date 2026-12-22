"""A small, provider-neutral client for large language models.

Design rules
* Optional. With no API key nothing here is called and the app works as before.
* No vendor SDK: plain HTTPS with the standard library, so the dependency list
  stays short and the transport can be replaced in tests.
* Structured output only. Every call carries a JSON schema; the answer is
  parsed and checked against it, and anything that does not fit is rejected.
* The prompt and the submitted code are never logged. Only provider, status
  and duration are.
* A per-process daily call cap protects a free quota from being drained by
  visitors.

Settings (environment variables)
    GEMINI_API_KEY / ANTHROPIC_API_KEY   keys, never stored in the repo
    LLM_PROVIDER      gemini | claude | none  (default: whichever key is set, Gemini first)
    GEMINI_MODEL      default gemini-3.1-flash-lite
    ANTHROPIC_MODEL   default claude-haiku-5-5
    LLM_TIMEOUT       seconds per attempt (default 20)
    LLM_MAX_RETRIES   extra attempts on 429 / 5xx / network errors (default 2)
    LLM_DAILY_LIMIT   calls per process per day (default 200)
"""

import datetime
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request

log = logging.getLogger("llm")

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent"
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
MAX_STRING = 4000
RETRY_STATUS = {429, 500, 502, 503, 504}


class LLMError(Exception):
    """Any failure to get a usable answer. The message is safe to show or log."""


# ------------------------------------------------------------------ settings
def provider():
    """The provider that would be used right now, or None."""
    choice = os.environ.get("LLM_PROVIDER", "").strip().lower()
    if choice == "none":
        return None
    has = {"gemini": bool(os.environ.get("GEMINI_API_KEY")), "claude": bool(os.environ.get("ANTHROPIC_API_KEY"))}
    if choice in has:
        return choice if has[choice] else None
    return "gemini" if has["gemini"] else ("claude" if has["claude"] else None)


def available():
    return provider() is not None


def _int(name, default):
    try:
        return max(0, int(os.environ.get(name, default)))
    except ValueError:
        return default


# ------------------------------------------------------------------ call budget
_budget = {"day": None, "used": 0}
_budget_lock = threading.Lock()


def _spend():
    limit = _int("LLM_DAILY_LIMIT", 200)
    today = datetime.date.today()
    with _budget_lock:
        if _budget["day"] != today:
            _budget["day"], _budget["used"] = today, 0
        if _budget["used"] >= limit:
            raise LLMError("The daily limit for AI calls has been reached. Try again tomorrow.")
        _budget["used"] += 1


# ------------------------------------------------------------------ transport (replaced in tests)
def _post(url, headers, body, timeout):
    """POST JSON, return (status, parsed_json_or_None). Network problems raise urllib.error.URLError."""
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers={"Content-Type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URLs only)
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8"))
        except ValueError:
            return exc.code, None


def _sleep(seconds):  # replaced in tests
    time.sleep(seconds)


# ------------------------------------------------------------------ schema check
_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "boolean": bool}
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def validate(value, schema, path="answer"):
    """Check `value` against a small JSON-schema subset and return a cleaned copy.

    Supported: type, properties, required, enum, items, maxItems, maxLength.
    Extra keys are dropped, strings lose control characters and are capped.
    """
    kind = schema.get("type")
    py = _TYPES.get(kind)
    if py is None:
        raise LLMError("%s: unsupported schema type %r" % (path, kind))
    if isinstance(value, bool) and kind in ("integer", "number"):
        raise LLMError("%s: expected %s" % (path, kind))
    if not isinstance(value, py):
        raise LLMError("%s: expected %s, got %s" % (path, kind, type(value).__name__))
    if kind == "string":
        value = _CONTROL.sub("", value).strip()
        if len(value) > schema.get("maxLength", MAX_STRING):
            value = value[: schema.get("maxLength", MAX_STRING)]
        if "enum" in schema and value not in schema["enum"]:
            raise LLMError("%s: %r is not an allowed value" % (path, value))
        return value
    if kind == "object":
        out = {}
        for key in schema.get("required", []):
            if key not in value:
                raise LLMError("%s: missing %r" % (path, key))
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                out[key] = validate(value[key], sub, "%s.%s" % (path, key))
        return out
    if kind == "array":
        items = value[: schema.get("maxItems", 20)]
        sub = schema.get("items", {"type": "string"})
        return [validate(v, sub, "%s[%d]" % (path, i)) for i, v in enumerate(items)]
    return value


# ------------------------------------------------------------------ providers
def _gemini_schema(schema):
    """Gemini's schema dialect: upper-case type names, no maxLength (we enforce lengths ourselves)."""
    out = {k: v for k, v in schema.items() if k not in ("type", "properties", "items", "maxLength")}
    out["type"] = schema["type"].upper()
    if "properties" in schema:
        out["properties"] = {k: _gemini_schema(v) for k, v in schema["properties"].items()}
    if "items" in schema:
        out["items"] = _gemini_schema(schema["items"])
    return out


def _gemini_request(system, user, schema, max_tokens):
    model = os.environ.get("GEMINI_MODEL", "gemini-3.1-flash-lite")
    body = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": {"responseMimeType": "application/json", "responseSchema": _gemini_schema(schema), "maxOutputTokens": max_tokens, "temperature": 0.2},
    }
    return GEMINI_URL % model, {"x-goog-api-key": os.environ["GEMINI_API_KEY"]}, body


def _gemini_extract(data):
    try:
        text = data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError):
        raise LLMError("The model returned no answer (it may have been blocked by a safety filter).") from None
    return _parse_json(text)


def _claude_request(system, user, schema, max_tokens):
    body = {
        "model": os.environ.get("ANTHROPIC_MODEL", "claude-haiku-5-5"),
        "max_tokens": max_tokens,
        "temperature": 0.2,
        "system": system,
        "messages": [{"role": "user", "content": user}],
        "tools": [{"name": "answer", "description": "Return the answer in this exact structure.", "input_schema": schema}],
        "tool_choice": {"type": "tool", "name": "answer"},
    }
    return ANTHROPIC_URL, {"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"}, body


def _claude_extract(data):
    for block in (data or {}).get("content", []):
        if isinstance(block, dict) and block.get("type") == "tool_use" and isinstance(block.get("input"), dict):
            return block["input"]
    raise LLMError("The model returned no structured answer.")


def _parse_json(text):
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    try:
        return json.loads(text)
    except ValueError:
        raise LLMError("The model's answer was not valid JSON.") from None


PROVIDERS = {"gemini": (_gemini_request, _gemini_extract), "claude": (_claude_request, _claude_extract)}


# ------------------------------------------------------------------ shared request loop
def _call(name, url, headers, body, extract, accept):
    """POST with timeout and retries; `extract` pulls the payload out, `accept` checks/cleans it."""
    timeout = _int("LLM_TIMEOUT", 20) or 20
    retries = _int("LLM_MAX_RETRIES", 2)
    _spend()
    start = time.monotonic()
    last = "unknown error"
    for attempt in range(retries + 1):
        try:
            status, data = _post(url, headers, body, timeout)
        except (urllib.error.URLError, TimeoutError, OSError):
            status, data, last = None, None, "network error or timeout"
        else:
            if status == 200:
                try:
                    result = accept(extract(data))
                except LLMError as exc:
                    log.warning("llm provider=%s outcome=bad_answer reason=%s ms=%d", name, exc, 1000 * (time.monotonic() - start))
                    raise
                log.info("llm provider=%s outcome=ok attempts=%d ms=%d", name, attempt + 1, 1000 * (time.monotonic() - start))
                return result
            last = "HTTP %s" % status
            if status not in RETRY_STATUS:
                break
        if attempt < retries:
            _sleep(min(8, 0.5 * 2 ** attempt))
    log.warning("llm provider=%s outcome=failed reason=%s ms=%d", name, last, 1000 * (time.monotonic() - start))
    raise LLMError("The AI service could not be reached (%s). The rule-based result is still shown." % last)


# ------------------------------------------------------------------ public calls
def generate_json(system, user, schema, max_tokens=700):
    """Ask the model for a JSON answer that fits `schema`. Returns the validated dict or raises LLMError."""
    name = provider()
    if name is None:
        raise LLMError("No AI provider is configured.")
    if schema.get("type") != "object":
        raise LLMError("The answer schema must be an object.")
    build, extract = PROVIDERS[name]
    url, headers, body = build(system, user, schema, max_tokens)
    return _call(name, url, headers, body, extract, lambda raw: validate(raw, schema))


EMBED_URL = "https://generativelanguage.googleapis.com/v1beta/models/%s:batchEmbedContents"
EMBED_BATCH = 50


def embeddings_available():
    """Embeddings come from Gemini (free tier). Claude has no embeddings endpoint."""
    return bool(os.environ.get("GEMINI_API_KEY")) and os.environ.get("LLM_PROVIDER", "").strip().lower() != "none"


def embed_model():
    return os.environ.get("GEMINI_EMBED_MODEL", "gemini-embedding-001")


def _embedding_extractor(n):
    def extract(data):
        try:
            vecs = [e["values"] for e in data["embeddings"]]
        except (KeyError, TypeError):
            raise LLMError("The embedding service returned no vectors.") from None
        if len(vecs) != n:
            raise LLMError("The embedding service returned the wrong number of vectors.")
        return vecs
    return extract


def embed_texts(texts, task="RETRIEVAL_DOCUMENT"):
    """Return one vector (list of floats) per text. task: RETRIEVAL_DOCUMENT for stored text, RETRIEVAL_QUERY for questions."""
    if not embeddings_available():
        raise LLMError("No embedding provider is configured (set GEMINI_API_KEY).")
    if task not in ("RETRIEVAL_DOCUMENT", "RETRIEVAL_QUERY"):
        raise LLMError("Unknown embedding task.")
    model = embed_model()
    vectors = []
    for i in range(0, len(texts), EMBED_BATCH):
        batch = texts[i:i + EMBED_BATCH]
        body = {"requests": [{"model": "models/" + model, "content": {"parts": [{"text": t[:8000]}]}, "taskType": task} for t in batch]}

        extract = _embedding_extractor(len(batch))

        vectors += _call("gemini", EMBED_URL % model, {"x-goog-api-key": os.environ["GEMINI_API_KEY"]}, body, extract, lambda v: v)
    return vectors
