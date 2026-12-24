"""Privacy checks across the whole app: submitted code never reaches logs, responses are not cached,
security headers are present, and users can delete their data."""

import hashlib
import hmac
import json
import logging
import time

import pytest

import github_pr
import jobs
import safelog
from app import create_app
from ml import llm
from ml.rag import retriever

MARK = "TOP_SECRET_MARKER_8841"
CODE = "password_value = '%s'\nimport os\nos.system(input())\n" % MARK
BODY = {"code": CODE, "language": "Python"}
SHA = "c" * 40


@pytest.fixture(autouse=True)
def offline_retriever(monkeypatch):
    """Never use the Gemini embedding search in tests (it would need the network)."""
    monkeypatch.setattr(retriever, "get_retriever", lambda: retriever.TfidfRetriever(retriever.load_kb()))


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s")
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setenv("METRICS_TOKEN", "m")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("JWT_SECRET", "x" * 32)


@pytest.fixture
def app_client(env):
    app = create_app(rate_limit_enabled=False, job_queue=jobs.LocalJobs(), database_url="sqlite://")
    return app.test_client()


def everything_logged(capsys, caplog):
    out = capsys.readouterr()
    return out.out + out.err + "\n".join(r.getMessage() + str(r.__dict__.get("where", "")) for r in caplog.records)


def hit_every_endpoint(c):
    c.get("/")
    c.post("/analyze", json=BODY)
    c.post("/fix", json=BODY)
    c.post("/jobs", json=BODY)
    c.post("/explain", json={**BODY, "consent": True, "rule_id": 1, "line": 3})
    c.post("/chat", json={**BODY, "consent": True, "message": "explain " + MARK})
    c.post("/auth/register", json={"email": "a@example.com", "password": MARK + "pw"})
    tok = c.post("/auth/login", json={"email": "a@example.com", "password": MARK + "pw"}).get_json()["token"]
    c.post("/analyze", json={**BODY, "save": True}, headers={"Authorization": "Bearer " + tok})
    c.get("/history", headers={"Authorization": "Bearer " + tok})
    body = json.dumps({"action": "opened", "repository": {"full_name": "a/b"}, "pull_request": {"number": 1, "head": {"sha": SHA}}}).encode()
    sig = "sha256=" + hmac.new(b"s", body, hashlib.sha256).hexdigest()
    c.post("/github/webhook", data=body, headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sig, "Content-Type": "application/json"})


def test_code_never_reaches_the_logs_on_the_normal_path(app_client, capsys, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(llm, "generate_json", lambda *a, **k: {"explanation": "e", "attack_example": "a", "safer_code": "s",
                                                               "sources": [], "answer": "ok"})
    hit_every_endpoint(app_client)
    time.sleep(0.3)
    assert MARK not in everything_logged(capsys, caplog)


def test_code_never_reaches_the_logs_when_a_library_quotes_it_in_an_exception(app_client, capsys, caplog, monkeypatch):
    """Parsers often put the offending text in the exception message. It must not be logged."""
    import pipeline

    def boom(code, *a, **k):
        raise RuntimeError("cannot parse: " + code)

    monkeypatch.setattr(pipeline, "detect_bugs", boom)
    caplog.set_level(logging.DEBUG)
    c = app_client
    assert c.post("/analyze", json=BODY).status_code == 500
    c.post("/jobs", json=BODY)
    time.sleep(0.5)                                   # the job fails in its thread
    logged = everything_logged(capsys, caplog)
    assert MARK not in logged
    assert "unhandled_error" in logged and "RuntimeError" in logged     # still useful: type and place are logged


def test_llm_failure_logs_do_not_contain_code(app_client, capsys, caplog, monkeypatch):
    def fail(*a, **k):
        raise llm.LLMError("provider echoed: " + MARK)

    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(llm, "generate_json", fail)
    r = app_client.post("/chat", json={**BODY, "consent": True, "message": "hi"})
    assert r.status_code == 502 and MARK not in r.get_data(as_text=True)


def test_safelog_where_has_type_and_places_but_no_message():
    try:
        raise ValueError("secret text " + MARK)
    except ValueError as exc:
        text = safelog.where(exc)
    assert "ValueError" in text and "test_privacy.py" in text and MARK not in text and "secret text" not in text


def test_llm_validation_error_does_not_echo_values():
    with pytest.raises(llm.LLMError) as e:
        llm.validate("SECRET-VALUE", {"type": "string", "enum": ["a", "b"]})
    assert "SECRET-VALUE" not in str(e.value)


# ---------- caching and headers ----------

@pytest.mark.parametrize("method,path", [("post", "/analyze"), ("post", "/jobs"), ("get", "/history"), ("post", "/auth/login"),
                                         ("get", "/health"), ("get", "/metrics")])
def test_api_responses_are_not_cacheable(app_client, method, path):
    r = getattr(app_client, method)(path, json=BODY) if method == "post" else getattr(app_client, method)(path)
    assert r.headers["Cache-Control"] == "no-store"


def test_security_headers_on_every_response(app_client):
    for path in ("/", "/health", "/nope", "/static/style.css"):
        h = app_client.get(path).headers
        assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
        assert h["Referrer-Policy"] == "no-referrer"
        csp = h["Content-Security-Policy"]
        for part in ("frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "connect-src 'self'"):
            assert part in csp


# ---------- user data control ----------

def register(c, email="u@example.com", password="correct horse battery"):
    r = c.post("/auth/register", json={"email": email, "password": password})
    return {"Authorization": "Bearer " + r.get_json()["token"]}


def test_delete_account_removes_user_and_history(app_client):
    c = app_client
    h = register(c)
    c.post("/analyze", json={**BODY, "save": True}, headers=h)
    assert c.get("/history", headers=h).get_json()["total"] == 1
    assert c.delete("/auth/me", json={"password": "wrong password!"}, headers=h).status_code == 403
    assert c.get("/auth/me", headers=h).status_code == 200
    assert c.delete("/auth/me", json={"password": "correct horse battery"}, headers=h).get_json() == {"deleted": True}
    assert c.get("/auth/me", headers=h).status_code == 401              # old token no longer works
    assert c.post("/auth/login", json={"email": "u@example.com", "password": "correct horse battery"}).status_code == 401
    with c.application.db.session() as s:
        from db import Analysis
        assert s.query(Analysis).count() == 0


def test_delete_account_needs_login_and_a_string_password(app_client):
    c = app_client
    assert c.delete("/auth/me", json={"password": "x"}).status_code == 401
    h = register(c)
    assert c.delete("/auth/me", json={"password": 123}, headers=h).status_code == 403
    assert c.delete("/auth/me", json={}, headers=h).status_code == 403
    assert c.delete("/auth/me", headers=h).status_code == 400


def test_delete_only_affects_the_caller(app_client):
    c = app_client
    a, b = register(c, "a@example.com"), register(c, "b@example.com")
    c.post("/analyze", json={**BODY, "save": True}, headers=a)
    c.post("/analyze", json={**BODY, "save": True}, headers=b)
    c.delete("/auth/me", json={"password": "correct horse battery"}, headers=a)
    assert c.get("/history", headers=b).get_json()["total"] == 1


def test_github_client_error_logs_have_no_token(caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(github_pr.GitHubError) as e:
        github_pr.GitHubClient("ghp_SECRETTOKEN", "http://127.0.0.1:1").get_json("/x")
    assert "ghp_SECRETTOKEN" not in str(e.value) + caplog.text
