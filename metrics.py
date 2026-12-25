"""Small in-process metrics in Prometheus text format (no extra dependency).

Counters live in memory of one process. With several gunicorn workers each worker keeps its own, so a
scrape sees one worker; use it for trends, not exact totals. Labels only ever hold route patterns,
methods, status codes and severities, never user input.
"""

import threading
import time

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.started = time.time()
        self.requests = {}      # (method, route, status) -> count
        self.latency = {}       # route -> [bucket counts..., +Inf count, sum]
        self.findings = {}      # severity -> count
        self.counters = {}      # name -> count

    def observe_request(self, method, route, status, seconds):
        with self.lock:
            key = (method, route, str(status))
            self.requests[key] = self.requests.get(key, 0) + 1
            h = self.latency.setdefault(route, [0] * (len(BUCKETS) + 1) + [0.0])
            for i, edge in enumerate(BUCKETS):
                if seconds <= edge:
                    h[i] += 1
            h[len(BUCKETS)] += 1
            h[-1] += seconds

    def add_findings(self, summary):
        with self.lock:
            for sev in ("high", "medium", "low"):
                self.findings[sev.upper()] = self.findings.get(sev.upper(), 0) + summary.get(sev, 0)

    def inc(self, name, amount=1):
        with self.lock:
            self.counters[name] = self.counters.get(name, 0) + amount

    def snapshot(self):
        with self.lock:
            return {
                "uptime_seconds": round(time.time() - self.started, 1),
                "requests": sum(self.requests.values()),
                "by_status": _group(self.requests, 2),
                "findings": dict(self.findings),
                "counters": dict(self.counters),
            }

    def render(self):
        with self.lock:
            out = ["# HELP analyzer_uptime_seconds Seconds since this process started.",
                   "# TYPE analyzer_uptime_seconds gauge",
                   "analyzer_uptime_seconds %.1f" % (time.time() - self.started),
                   "# HELP analyzer_http_requests_total HTTP requests by method, route and status.",
                   "# TYPE analyzer_http_requests_total counter"]
            for (method, route, status), n in sorted(self.requests.items()):
                out.append('analyzer_http_requests_total{method="%s",route="%s",status="%s"} %d' % (method, route, status, n))
            out += ["# HELP analyzer_http_request_seconds Request duration by route.",
                    "# TYPE analyzer_http_request_seconds histogram"]
            for route, h in sorted(self.latency.items()):
                for i, edge in enumerate(BUCKETS):
                    out.append('analyzer_http_request_seconds_bucket{route="%s",le="%s"} %d' % (route, edge, h[i]))
                out.append('analyzer_http_request_seconds_bucket{route="%s",le="+Inf"} %d' % (route, h[len(BUCKETS)]))
                out.append('analyzer_http_request_seconds_sum{route="%s"} %.6f' % (route, h[-1]))
                out.append('analyzer_http_request_seconds_count{route="%s"} %d' % (route, h[len(BUCKETS)]))
            out += ["# HELP analyzer_findings_total Findings reported by /analyze, by severity.",
                    "# TYPE analyzer_findings_total counter"]
            for sev, n in sorted(self.findings.items()):
                out.append('analyzer_findings_total{severity="%s"} %d' % (sev, n))
            for name, n in sorted(self.counters.items()):
                out += ["# TYPE analyzer_%s counter" % name, "analyzer_%s %d" % (name, n)]
        return "\n".join(out) + "\n"


def _group(requests, index):
    out = {}
    for key, n in requests.items():
        out[key[index]] = out.get(key[index], 0) + n
    return out
