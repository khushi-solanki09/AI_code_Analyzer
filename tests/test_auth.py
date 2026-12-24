"""Accounts, JWT and history. Runs on in-memory SQLite always, and on PostgreSQL too when
TEST_DATABASE_URL is set (CI does this with a postgres service container)."""

import datetime
import os

import jwt
import pytest

import auth
from app import create_app
from db import Analysis, User

CODE = "def run(s):\n    return eval(s)\n"
URLS = ["sqlite://"] + ([os.environ["TEST_DATABASE_URL"]] if os.environ.get("TEST_DATABASE_URL") else [])


@pytest.fixture(params=URLS, ids=lambda u: u.split(":")[0])
def client(request, monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "test-secret-test-secret-test-secret-123")
    app = create_app(rate_limit_enabled=False, database_url=request.param)
    app.db.reset()
    app.config["TESTING"] = True
    yield app.test_client()
    app.db.reset()


def register(client, email="a@example.com", password="correct horse"):
    return client.post("/auth/register", json={"email": email, "password": password})


def headers(token):
    return {"Authorization": "Bearer " + token}


def test_register_login_me(client):
    r = register(client)
    assert r.status_code == 201
    token = r.get_json()["token"]
    assert client.get("/auth/me", headers=headers(token)).get_json()["email"] == "a@example.com"
    r = client.post("/auth/login", json={"email": "A@Example.com ", "password": "correct horse"})
    assert r.status_code == 200 and r.get_json()["user"]["email"] == "a@example.com"


def test_password_is_hashed_in_the_database(client):
    register(client, password="my plain password")
    with client.application.db.session() as s:
        stored = s.query(User).one().password_hash
    assert "my plain password" not in stored and stored.startswith(("scrypt:", "pbkdf2:"))


@pytest.mark.parametrize("payload", [
    {"email": "nope", "password": "correct horse"},
    {"email": "a@example.com", "password": "short"},
    {"email": "a@example.com", "password": "x" * 129},
    {"email": 5, "password": "correct horse"},
    {"email": "a@example.com"},
])
def test_register_validation(client, payload):
    assert client.post("/auth/register", json=payload).status_code == 400


def test_duplicate_email_is_409(client):
    register(client)
    assert register(client, email="A@example.COM").status_code == 409


@pytest.mark.parametrize("email,password", [("a@example.com", "wrong password"), ("nobody@example.com", "correct horse"), ("bad", "x")])
def test_login_failures_look_the_same(client, email, password):
    register(client)
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 401 and r.get_json()["error"] == "Invalid email or password."


def test_requires_a_valid_token(client):
    for h in ({}, {"Authorization": "Bearer nonsense"}, {"Authorization": "Basic abc"}):
        assert client.get("/auth/me", headers=h).status_code == 401
        assert client.get("/history", headers=h).status_code == 401


def test_expired_and_forged_tokens_are_rejected(client):
    user_id = register(client).get_json()["user"]["id"]
    secret = "test-secret-test-secret-test-secret-123"
    past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    expired = jwt.encode({"sub": str(user_id), "exp": past}, secret, algorithm="HS256")
    wrong_key = auth.make_token(user_id, "another-secret-another-secret-123456")
    none_alg = jwt.encode({"sub": str(user_id), "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)}, key=None, algorithm="none")
    for bad in (expired, wrong_key, none_alg):
        assert client.get("/auth/me", headers=headers(bad)).status_code == 401


def test_token_of_a_deleted_user_stops_working(client):
    token = register(client).get_json()["token"]
    with client.application.db.session() as s:
        s.delete(s.query(User).one())
    assert client.get("/auth/me", headers=headers(token)).status_code == 401


def test_nothing_is_saved_unless_asked(client):
    token = register(client).get_json()["token"]
    r = client.post("/analyze", json={"code": CODE, "language": "Python"}, headers=headers(token))
    assert r.status_code == 200 and "saved_id" not in r.get_json()
    assert client.get("/history", headers=headers(token)).get_json()["total"] == 0


def test_save_needs_login(client):
    r = client.post("/analyze", json={"code": CODE, "language": "Python", "save": True})
    assert r.status_code == 401 and "Log in" in r.get_json()["error"]


def test_save_list_open_delete(client):
    token = register(client).get_json()["token"]
    r = client.post("/analyze", json={"code": CODE, "language": "Python", "save": True}, headers=headers(token))
    saved_id = r.get_json()["saved_id"]
    listing = client.get("/history", headers=headers(token)).get_json()
    assert listing["total"] == 1 and listing["items"][0]["high"] >= 1 and "code" not in listing["items"][0]
    item = client.get("/history/%d" % saved_id, headers=headers(token)).get_json()
    assert item["code"] == CODE and item["findings"][0]["line"] == 2
    assert client.delete("/history/%d" % saved_id, headers=headers(token)).status_code == 200
    assert client.get("/history/%d" % saved_id, headers=headers(token)).status_code == 404
    assert client.delete("/history/%d" % saved_id, headers=headers(token)).status_code == 404


def test_users_cannot_see_each_others_history(client):
    t1 = register(client, "one@example.com").get_json()["token"]
    t2 = register(client, "two@example.com").get_json()["token"]
    saved_id = client.post("/analyze", json={"code": CODE, "language": "Python", "save": True}, headers=headers(t1)).get_json()["saved_id"]
    assert client.get("/history", headers=headers(t2)).get_json()["total"] == 0
    assert client.get("/history/%d" % saved_id, headers=headers(t2)).status_code == 404
    assert client.delete("/history/%d" % saved_id, headers=headers(t2)).status_code == 404
    assert client.get("/history/%d" % saved_id, headers=headers(t1)).status_code == 200


def test_history_paging_and_bad_params(client):
    token = register(client).get_json()["token"]
    for _ in range(3):
        client.post("/analyze", json={"code": CODE, "language": "Python", "save": True}, headers=headers(token))
    page = client.get("/history?limit=2&offset=0", headers=headers(token)).get_json()
    assert len(page["items"]) == 2 and page["total"] == 3
    assert client.get("/history?limit=abc", headers=headers(token)).status_code == 400
    ids = [i["id"] for i in page["items"]]
    assert ids == sorted(ids, reverse=True)  # newest first


def test_save_must_be_a_boolean(client):
    assert client.post("/analyze", json={"code": CODE, "language": "Python", "save": "yes"}).status_code == 400


def test_submitted_code_and_credentials_are_not_logged(client, capfd):
    register(client, password="PASSWORD_MARKER_123")
    token = client.post("/auth/login", json={"email": "a@example.com", "password": "PASSWORD_MARKER_123"}).get_json()["token"]
    client.post("/analyze", json={"code": CODE + "# CODE_MARKER\n", "language": "Python", "save": True}, headers=headers(token))
    out = capfd.readouterr()
    text = out.out + out.err
    for marker in ("PASSWORD_MARKER_123", "CODE_MARKER", token):
        assert marker not in text


def test_deleting_a_user_removes_their_history(client):
    token = register(client).get_json()["token"]
    client.post("/analyze", json={"code": CODE, "language": "Python", "save": True}, headers=headers(token))
    with client.application.db.session() as s:
        assert s.query(Analysis).count() == 1
        s.delete(s.query(User).one())
    with client.application.db.session() as s:
        assert s.query(Analysis).count() == 0


def test_database_url_forms():
    from db import normalize_url
    assert normalize_url("postgres://u:p@h/db") == "postgresql+psycopg2://u:p@h/db"
    assert normalize_url("postgresql://u:p@h/db") == "postgresql+psycopg2://u:p@h/db"
    assert normalize_url("sqlite:///x.db") == "sqlite:///x.db"
