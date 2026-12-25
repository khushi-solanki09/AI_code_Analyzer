"""Check a running deployment end to end (standard library only).

    python scripts/smoke_test.py https://your-app.onrender.com
    python scripts/smoke_test.py http://localhost:8000 --no-account

It waits for a sleeping free instance to wake up (up to 2 minutes), then checks the page, the security
headers, /analyze, the AI status endpoint and, unless --no-account is given, register -> login -> save ->
history -> delete account (the test account is removed at the end). Exit code 0 means everything passed."""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import uuid

SAMPLE = {"code": "import os\nos.system(input())\n", "language": "Python"}


def call(base, method, path, body=None, token=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def wait_until_awake(base, seconds=120):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if call(base, "GET", "/health", timeout=15)[0] == 200:
                return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(5)
    return False


def run(base, account=True, log=print):
    """Returns a list of (name, passed, detail)."""
    results = []

    def check(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        log("%s  %s %s" % ("PASS" if ok else "FAIL", name, ("(" + detail + ")") if detail and not ok else ""))

    base = base.rstrip("/")
    check("server answers /health", wait_until_awake(base))
    if not results[0][1]:
        return results

    status, headers, body = call(base, "GET", "/")
    check("home page loads", status == 200 and b"codeInput" in body, "status %s" % status)
    h = {k.lower(): v for k, v in headers.items()}
    check("security headers present", "content-security-policy" in h and h.get("x-content-type-options") == "nosniff"
          and h.get("x-frame-options") == "DENY", "")

    status, headers, body = call(base, "POST", "/analyze", SAMPLE)
    data = json.loads(body) if status == 200 else {}
    check("/analyze finds the command injection", status == 200 and data.get("bug_summary", {}).get("high", 0) >= 1, "status %s" % status)
    check("analysis is not cacheable", {k.lower(): v for k, v in headers.items()}.get("cache-control") == "no-store")

    status, _, body = call(base, "POST", "/analyze", {"code": "", "language": "Python"})
    check("bad input gets a JSON 400", status == 400 and "error" in json.loads(body))

    status, _, body = call(base, "GET", "/ai-status")
    ai = json.loads(body) if status == 200 else {}
    check("/ai-status answers", status == 200 and "available" in ai, "status %s" % status)
    log("INFO  AI features are %s" % ("ON" if ai.get("available") else "OFF (rule-based only)"))

    status, _, _ = call(base, "POST", "/explain", {**SAMPLE, "rule_id": 1, "line": 2})
    check("AI explain refuses without consent", status in (400, 403), "status %s" % status)

    if account:
        email = "smoke-%s@example.com" % uuid.uuid4().hex[:10]
        password = "smoke-" + uuid.uuid4().hex
        status, _, body = call(base, "POST", "/auth/register", {"email": email, "password": password})
        reg = json.loads(body) if status == 201 else {}
        check("register works", status == 201 and "token" in reg, "status %s" % status)
        if "token" in reg:
            status, _, body = call(base, "POST", "/auth/login", {"email": email, "password": password})
            token = json.loads(body).get("token") if status == 200 else None
            check("login works", bool(token), "status %s" % status)
            if token:
                status, _, body = call(base, "POST", "/analyze", {**SAMPLE, "save": True}, token)
                check("analysis can be saved", status == 200 and "saved_id" in json.loads(body), "status %s" % status)
                status, _, body = call(base, "GET", "/history", token=token)
                check("history lists it", status == 200 and json.loads(body).get("total") == 1, "status %s" % status)
                status, _, _ = call(base, "DELETE", "/auth/me", {"password": password}, token)
                check("test account deleted", status == 200, "status %s" % status)
                status, _, _ = call(base, "GET", "/auth/me", token=token)
                check("old token no longer works", status == 401, "status %s" % status)
    return results


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--no-account", action="store_true", help="skip the register/login/history checks")
    args = ap.parse_args(argv)
    results = run(args.url, account=not args.no_account)
    failed = [r for r in results if not r[1]]
    print("\n%d of %d checks passed." % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
