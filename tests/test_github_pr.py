"""GitHub pull request reviews: webhook security, diff handling, review posting, API client."""

import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import github_pr
import jobs
from app import create_app

SECRET = "whsec-test"
TOKEN = "ghp_TESTTOKEN_do_not_leak"
SHA = "a" * 40
EVENT = {
    "action": "opened",
    "repository": {"full_name": "khushi/demo"},
    "pull_request": {"number": 7, "head": {"sha": SHA}},
}


def sign(body, secret=SECRET):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    monkeypatch.delenv("GITHUB_ALLOWED_REPOS", raising=False)


@pytest.fixture
def client(env):
    return create_app(rate_limit_enabled=False, job_queue=jobs.LocalJobs()).test_client()


def post(client, payload=EVENT, event="pull_request", secret=SECRET, raw=None, signature=None):
    body = raw if raw is not None else json.dumps(payload).encode()
    headers = {"X-GitHub-Event": event, "Content-Type": "application/json",
               "X-Hub-Signature-256": signature if signature is not None else sign(body, secret)}
    return client.post("/github/webhook", data=body, headers=headers)


# ---------- webhook security ----------

def test_valid_signed_event_is_queued(client):
    r = post(client)
    assert r.status_code == 202 and r.get_json()["queued"] is True


def test_bad_or_missing_signature_is_401(client):
    assert post(client, secret="wrong").status_code == 401
    assert post(client, signature="").status_code == 401
    assert post(client, signature="sha256=").status_code == 401
    assert post(client, signature="md5=" + "0" * 32).status_code == 401
    body = json.dumps(EVENT).encode()
    assert post(client, raw=body + b" ", signature=sign(body)).status_code == 401   # body changed after signing


def test_disabled_without_secret_or_token(monkeypatch):
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    c = create_app(rate_limit_enabled=False, job_queue=jobs.LocalJobs()).test_client()
    assert post(c).status_code == 503
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    assert post(c).status_code == 503          # token still missing


def test_ping_and_unrelated_events_are_ignored(client):
    assert post(client, {"zen": "x"}, event="ping").get_json() == {"ok": True}
    assert post(client, {}, event="push").get_json() == {"ignored": True}
    closed = {**EVENT, "action": "closed"}
    assert post(client, closed).get_json() == {"ignored": True}


@pytest.mark.parametrize("mutate", [
    lambda e: e["repository"].update(full_name="../../etc/passwd"),
    lambda e: e["repository"].update(full_name="a/b/c"),
    lambda e: e["pull_request"].update(number=0),
    lambda e: e["pull_request"].update(number="7; drop"),
    lambda e: e["pull_request"].update(number=True),
    lambda e: e["pull_request"]["head"].update(sha="main"),
    lambda e: e["pull_request"]["head"].update(sha="A" * 40),
    lambda e: e.pop("pull_request"),
])
def test_unusable_event_fields_are_rejected(client, mutate):
    event = json.loads(json.dumps(EVENT))
    mutate(event)
    assert post(client, event).status_code == 400


def test_allowlist(client, monkeypatch):
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "someone/else, Khushi/Demo")
    assert post(client).status_code == 202          # case-insensitive match
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "someone/else")
    assert post(client).get_json() == {"ignored": True}


def test_non_json_body_with_valid_signature(client):
    assert post(client, raw=b"not json").get_json() == {"ignored": True}


# ---------- diff parsing ----------

def test_added_lines_single_and_multiple_hunks():
    patch = ("@@ -1,3 +1,4 @@\n a\n+b\n c\n d\n"
             "@@ -10,2 +11,3 @@\n x\n-y\n+z\n+w\n")
    assert github_pr.added_lines(patch) == {2, 12, 13}


def test_added_lines_handles_no_newline_marker_and_empty():
    assert github_pr.added_lines("@@ -0,0 +1,2 @@\n+a\n+b\n\\ No newline at end of file") == {1, 2}
    assert github_pr.added_lines("") == set() and github_pr.added_lines(None) == set()


# ---------- review flow with a fake GitHub ----------

VULN = "import os\n\ndef run(x):\n    os.system(x)\n    return 1\n"       # line 4 is the vulnerable one


class FakeGitHub:
    def __init__(self, files, texts, fail_inline=False):
        self.files, self.texts, self.posted, self.fail_inline = files, texts, [], fail_inline

    def get_json(self, path):
        assert "/pulls/7/files" in path
        return self.files if "page=1" in path else []

    def get_text(self, path):
        assert path.endswith("?ref=" + SHA)
        return self.texts[path.split("/contents/")[1].split("?")[0]]

    def post_json(self, path, body):
        assert path == "/repos/khushi/demo/pulls/7/reviews"
        if self.fail_inline and body["comments"]:
            raise github_pr.GitHubError(422)
        self.posted.append(body)
        return {}


def pr_file(name, patch, status="modified"):
    return {"filename": name, "patch": patch, "status": status}


def test_only_changed_lines_get_comments():
    gh = FakeGitHub([pr_file("app.py", "@@ -1,5 +1,5 @@\n import os\n \n def run(x):\n+    os.system(x)\n     return 1\n")],
                    {"app.py": VULN})
    out = github_pr.review_pull_request(gh, "khushi/demo", 7, SHA)
    review = gh.posted[0]
    assert review["event"] == "COMMENT" and review["commit_id"] == SHA
    assert [c["line"] for c in review["comments"]] == [4]
    assert review["comments"][0]["path"] == "app.py" and review["comments"][0]["side"] == "RIGHT"
    assert out["findings"] == 1 and out["files_checked"] == 1
    assert "not sent to any AI service" in review["body"]


def test_findings_on_untouched_lines_are_ignored():
    gh = FakeGitHub([pr_file("app.py", "@@ -5,1 +5,1 @@\n-    return 0\n+    return 1\n")], {"app.py": VULN})
    out = github_pr.review_pull_request(gh, "khushi/demo", 7, SHA)
    assert out["findings"] == 0 and gh.posted[0]["comments"] == []
    assert "no issues" in gh.posted[0]["body"]


def test_unsupported_removed_and_patchless_files_are_skipped():
    files = [pr_file("logo.png", "@@ -0,0 +1 @@\n+x"), pr_file("old.py", "@@ -1 +0,0 @@\n-x", "removed"),
             {"filename": "big.py", "status": "modified"}, pr_file("README.md", "@@ -1 +1 @@\n+hi")]
    gh = FakeGitHub(files, {})
    out = github_pr.review_pull_request(gh, "khushi/demo", 7, SHA)
    assert out["files_checked"] == 0 and out["skipped"] == 4


def test_huge_file_is_skipped():
    gh = FakeGitHub([pr_file("a.py", "@@ -0,0 +1 @@\n+x")], {"a.py": "x = 1\n" * 20000})
    assert github_pr.review_pull_request(gh, "khushi/demo", 7, SHA)["skipped"] == 1


def test_comment_cap_and_summary_note(monkeypatch):
    monkeypatch.setattr(github_pr, "MAX_COMMENTS", 2)
    text = "import os\n" + "".join("os.system(input())\n" for _ in range(5))
    patch = "@@ -0,0 +1,6 @@\n" + "+x\n" * 6
    gh = FakeGitHub([pr_file("m.py", patch)], {"m.py": text})
    out = github_pr.review_pull_request(gh, "khushi/demo", 7, SHA)
    assert out["comments"] == 2 and out["findings"] > 2
    assert "first 2 comments" in gh.posted[0]["body"]


def test_422_falls_back_to_a_summary_comment():
    gh = FakeGitHub([pr_file("app.py", "@@ -1,5 +1,5 @@\n import os\n \n def run(x):\n+    os.system(x)\n     return 1\n")],
                    {"app.py": VULN}, fail_inline=True)
    github_pr.review_pull_request(gh, "khushi/demo", 7, SHA)
    assert len(gh.posted) == 1 and gh.posted[0]["comments"] == [] and "`app.py:4`" in gh.posted[0]["body"]


def test_other_github_errors_propagate():
    class Down(FakeGitHub):
        def post_json(self, path, body):
            raise github_pr.GitHubError(403)

    gh = Down([pr_file("app.py", "@@ -0,0 +1 @@\n+x")], {"app.py": "x = 1\n"})
    with pytest.raises(github_pr.GitHubError):
        github_pr.review_pull_request(gh, "khushi/demo", 7, SHA)


def test_job_runs_through_the_queue(env, monkeypatch):
    gh = FakeGitHub([pr_file("app.py", "@@ -1,5 +1,5 @@\n import os\n \n def run(x):\n+    os.system(x)\n     return 1\n")],
                    {"app.py": VULN})
    monkeypatch.setattr(github_pr, "GitHubClient", lambda token: gh)
    result = jobs._execute({"kind": "github_pr", "repo": "khushi/demo", "number": 7, "sha": SHA})
    assert result["findings"] == 1


# ---------- HTTP client against a local fake GitHub ----------

class Handler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def _reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        Handler.seen.append((self.command, self.path, self.headers.get("Authorization")))
        if "missing" in self.path:
            return self._reply(404, {"message": "Not Found with " + TOKEN})
        self._reply(200, [{"ok": 1}])

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        Handler.seen.append((self.command, self.path, json.loads(self.rfile.read(n))))
        self._reply(201, {"id": 1})


@pytest.fixture
def fake_api():
    Handler.seen = []
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_port
    srv.shutdown()


def test_client_sends_token_and_posts_json(fake_api):
    c = github_pr.GitHubClient(TOKEN, fake_api)
    assert c.get_json("/repos/a/b/pulls/1/files") == [{"ok": 1}]
    c.post_json("/repos/a/b/pulls/1/reviews", {"event": "COMMENT"})
    assert Handler.seen[0][2] == "Bearer " + TOKEN
    assert Handler.seen[1][2] == {"event": "COMMENT"}


def test_client_errors_never_contain_the_token(fake_api):
    c = github_pr.GitHubClient(TOKEN, fake_api)
    with pytest.raises(github_pr.GitHubError) as e:
        c.get_json("/missing")
    assert e.value.status == 404 and TOKEN not in str(e.value) and "Not Found" not in str(e.value)
    with pytest.raises(github_pr.GitHubError) as e2:
        github_pr.GitHubClient(TOKEN, "http://127.0.0.1:1").get_json("/x")
    assert e2.value.status == 0 and TOKEN not in str(e2.value)


def test_client_requires_a_token():
    with pytest.raises(ValueError):
        github_pr.GitHubClient("")


def test_failed_review_job_reports_generic_error_without_token(env, monkeypatch):
    monkeypatch.setattr(github_pr, "GitHubClient", lambda token: (_ for _ in ()).throw(github_pr.GitHubError(401)))
    q = jobs.LocalJobs()
    job_id = q.submit({"kind": "github_pr", "repo": "khushi/demo", "number": 7, "sha": SHA})
    for _ in range(100):
        info = q.status(job_id)
        if info["status"] == "failed":
            break
        threading.Event().wait(0.05)
    assert info["status"] == "failed" and TOKEN not in json.dumps(info)
