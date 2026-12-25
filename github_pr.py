"""Review pull requests on GitHub.

Flow: GitHub sends a `pull_request` webhook -> we check its signature, queue a job (identifiers only,
no code) -> the job lists the PR's changed files, analyzes the ones in a supported language and posts ONE
review with inline comments on the lines the PR added or changed.

Safety:
* The webhook body is trusted only if its HMAC-SHA256 signature matches GITHUB_WEBHOOK_SECRET.
* Pull request code is untrusted. It is only read as text and analyzed statically, never run.
* Nothing goes to an AI service: comments come from the analyzer's own rules.
* The token (GITHUB_TOKEN) is only ever sent to the GitHub API and is never logged or put in errors.
* The review is a plain COMMENT, so it can never block a merge.
"""

import hmac
import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from hashlib import sha256

from pipeline import run_analysis

log = logging.getLogger("github_pr")

API_URL = "https://api.github.com"
MAX_FILES = 25               # supported files analyzed per PR
MAX_FILE_CHARS = 50_000      # same limit as /analyze
MAX_COMMENTS = 25            # inline comments per review
HANDLED_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".java": "java",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".h": "cpp", ".sql": "sql",
}
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class GitHubError(Exception):
    """A GitHub API call failed. Carries the status only, never headers or tokens."""

    def __init__(self, status, message="GitHub API error"):
        super().__init__("%s (HTTP %s)" % (message, status))
        self.status = status


# ---------- webhook ----------

def verify_signature(secret, body, header):
    """True only if `header` ("sha256=<hex>") is the HMAC-SHA256 of `body` under `secret`."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode(), body, sha256).hexdigest()
    return hmac.compare_digest(expected, header[len("sha256="):])


def allowed_repos():
    raw = os.environ.get("GITHUB_ALLOWED_REPOS", "")
    return {r.strip().lower() for r in raw.split(",") if r.strip()}


def job_from_event(event, payload):
    """Turn a webhook into a job payload, or None if the event is not one we act on.
    Raises ValueError for a pull_request event with unusable fields."""
    if event != "pull_request" or not isinstance(payload, dict):
        return None
    if payload.get("action") not in HANDLED_ACTIONS:
        return None
    pr = payload.get("pull_request")
    repo = (payload.get("repository") or {}).get("full_name")
    if not isinstance(pr, dict) or not isinstance(repo, str):
        raise ValueError("incomplete pull_request event")
    number = pr.get("number")
    sha = (pr.get("head") or {}).get("sha")
    if not REPO_RE.match(repo) or not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise ValueError("bad repository or pull request number")
    if not isinstance(sha, str) or not SHA_RE.match(sha):
        raise ValueError("bad commit sha")
    allow = allowed_repos()
    if allow and repo.lower() not in allow:
        return None
    return {"kind": "github_pr", "repo": repo, "number": number, "sha": sha}


# ---------- GitHub API ----------

class GitHubClient:
    def __init__(self, token, api_url=None):
        if not token:
            raise ValueError("GITHUB_TOKEN is not set")
        self._token = token
        self.api_url = (api_url or os.environ.get("GITHUB_API_URL") or API_URL).rstrip("/")

    def _call(self, method, path, body=None, accept="application/vnd.github+json"):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.api_url + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self._token,
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ai-code-analyzer",
            "Content-Type": "application/json",
        })
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.read()
        except urllib.error.HTTPError as err:
            raise GitHubError(err.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise GitHubError(0, "GitHub API unreachable") from None

    def get_json(self, path):
        return json.loads(self._call("GET", path))

    def get_text(self, path):
        return self._call("GET", path, accept="application/vnd.github.raw+json").decode("utf-8", "replace")

    def post_json(self, path, body):
        return json.loads(self._call("POST", path, body) or b"{}")


# ---------- diff + review ----------

def added_lines(patch):
    """Line numbers (in the new file) of lines a unified-diff `patch` adds."""
    lines, current = set(), None
    for row in (patch or "").split("\n"):
        m = HUNK_RE.match(row)
        if m:
            current = int(m.group(1))
            continue
        if current is None or row.startswith("\\"):
            continue
        if row.startswith("+"):
            lines.add(current)
            current += 1
        elif row.startswith("-"):
            continue
        else:
            current += 1
    return lines


def language_for(path):
    return EXTENSIONS.get(os.path.splitext(path)[1].lower())


def _comment_body(finding):
    parts = ["**%s** | %s | rule %s" % (finding["severity"], finding.get("cwe") or "no CWE", finding["rule_id"]),
             "", finding["message"]]
    if finding.get("fix"):
        parts += ["", "Suggested fix: " + finding["fix"]]
    return "\n".join(parts)


def _summary(files_checked, found, posted, skipped, truncated):
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in found:
        counts[f["severity"]] += 1
    if not found:
        head = "AI Code Analyzer found no issues in the changed lines of %d file(s)." % files_checked
    else:
        head = ("AI Code Analyzer found %d issue(s) in the changed lines of %d file(s): "
                "%d high, %d medium, %d low." % (len(found), files_checked, counts["HIGH"], counts["MEDIUM"], counts["LOW"]))
    notes = ["", "Static analysis only. Your code was not run and was not sent to any AI service."]
    if truncated:
        notes.append("Showing the first %d comments." % posted)
    if skipped:
        notes.append("%d file(s) were skipped (unsupported language, removed, binary or too large)." % skipped)
    return head + "\n" + "\n".join(notes)


def review_pull_request(client, repo, number, sha):
    """Analyze the PR's changed lines and post one review. Returns a small summary dict (no code)."""
    base = "/repos/%s/pulls/%d" % (repo, number)
    files, page = [], 1
    while page <= 3:                                   # at most 300 changed files looked at
        batch = client.get_json("%s/files?per_page=100&page=%d" % (base, page))
        files.extend(batch)
        if len(batch) < 100:
            break
        page += 1

    found, checked, skipped = [], 0, 0
    for f in files:
        path, language = f.get("filename", ""), language_for(f.get("filename", ""))
        if language is None or f.get("status") == "removed" or not f.get("patch") or checked >= MAX_FILES:
            skipped += 1
            continue
        changed = added_lines(f["patch"])
        text = client.get_text("/repos/%s/contents/%s?ref=%s" % (repo, urllib.parse.quote(path), sha))
        if len(text) > MAX_FILE_CHARS or not text.strip():
            skipped += 1
            continue
        checked += 1
        result = run_analysis(text, language, run_ml=False)
        for bug in result["bugs"]:
            if bug["line"] in changed:
                found.append({**bug, "path": path})

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    found.sort(key=lambda b: (order[b["severity"]], b["path"], b["line"]))
    shown = found[:MAX_COMMENTS]
    comments = [{"path": b["path"], "line": b["line"], "side": "RIGHT", "body": _comment_body(b)} for b in shown]
    body = _summary(checked, found, len(shown), skipped, len(found) > len(shown))
    review = {"commit_id": sha, "event": "COMMENT", "body": body, "comments": comments}
    try:
        client.post_json(base + "/reviews", review)
    except GitHubError as err:
        if err.status != 422 or not comments:
            raise
        # GitHub refused an inline position: fall back to one summary comment listing the findings.
        lines = ["- `%s:%d` **%s** %s" % (b["path"], b["line"], b["severity"], b["message"]) for b in shown]
        client.post_json(base + "/reviews", {"commit_id": sha, "event": "COMMENT", "comments": [], "body": body + "\n\n" + "\n".join(lines)})
    return {"files_checked": checked, "findings": len(found), "comments": len(shown), "skipped": skipped}


def run_job(payload):
    """Entry point used by the job queue."""
    client = GitHubClient(os.environ.get("GITHUB_TOKEN"))
    return review_pull_request(client, payload["repo"], payload["number"], payload["sha"])


