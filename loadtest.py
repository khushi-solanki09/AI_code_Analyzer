"""Small load test for POST /analyze (standard library only).

    python loadtest.py http://localhost:8000 --users 8 --seconds 20

Start the server with RATE_LIMIT_ENABLED=0, otherwise you measure the rate limiter (429s).
Prints requests per second, latency percentiles and error counts."""

import argparse
import json
import threading
import time
import urllib.error
import urllib.request

SAMPLE = {"code": ("import os\nimport pickle\n\ndef run(request):\n    name = request.args.get('n')\n"
                   "    os.system('ls ' + name)\n    return pickle.loads(request.data)\n\n"
                   "def total(items):\n    t = 0\n    for i in items:\n        for j in items:\n            t += i * j\n    return t\n"),
          "language": "Python"}


def percentile(sorted_values, p):
    if not sorted_values:
        return 0.0
    k = min(len(sorted_values) - 1, max(0, int(round(p / 100 * len(sorted_values) + 0.5)) - 1))
    return sorted_values[k]


def one_request(url, body):
    req = urllib.request.Request(url + "/analyze", data=body, headers={"Content-Type": "application/json"})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
            status = resp.status
    except urllib.error.HTTPError as err:
        status = err.code
    except (urllib.error.URLError, TimeoutError, OSError):
        status = 0
    return status, time.perf_counter() - start


def run(url, users, seconds):
    body = json.dumps(SAMPLE).encode()
    deadline = time.perf_counter() + seconds
    results, lock = [], threading.Lock()

    def worker():
        while time.perf_counter() < deadline:
            r = one_request(url, body)
            with lock:
                results.append(r)

    started = time.perf_counter()
    threads = [threading.Thread(target=worker) for _ in range(users)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return summarize(results, time.perf_counter() - started, users)


def summarize(results, elapsed, users):
    ok = sorted(t for s, t in results if s == 200)
    errors = {}
    for s, _ in results:
        if s != 200:
            errors[s] = errors.get(s, 0) + 1
    return {
        "users": users, "seconds": round(elapsed, 1), "requests": len(results), "ok": len(ok),
        "requests_per_second": round(len(results) / elapsed, 1) if elapsed else 0,
        "p50_ms": round(percentile(ok, 50) * 1000, 1), "p95_ms": round(percentile(ok, 95) * 1000, 1),
        "p99_ms": round(percentile(ok, 99) * 1000, 1), "max_ms": round(ok[-1] * 1000, 1) if ok else 0,
        "errors": errors,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--users", type=int, default=8)
    ap.add_argument("--seconds", type=int, default=20)
    a = ap.parse_args()
    print(json.dumps(run(a.url.rstrip("/"), a.users, a.seconds), indent=2))
