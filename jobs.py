"""Background analysis jobs.

Two interchangeable back ends behind one small interface:

    submit(payload) -> job_id          payload = {"code", "language", "run_bug", ...}
    status(job_id)  -> dict or None    {"status": queued|running|done|failed, "result"/"error"}

* RedisJobs: the request only puts the job on a Redis list. A separate worker process
  (`python worker.py`) takes jobs off the list and runs them, so slow or many analyses
  never block the web workers.
* LocalJobs: used when REDIS_URL is not set. Same behaviour with a small thread pool inside
  the web process, so the app works with no extra services.

Privacy: the submitted code sits in the job record only until the job is finished and is then
removed; the record itself (status and result) expires after JOB_TTL_SECONDS. Job ids are
random 128-bit tokens. Code is never logged.
"""

import json
import logging
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import safelog
from pipeline import run_analysis

log = logging.getLogger("jobs")

JOB_TTL_SECONDS = 600          # how long a finished job can be fetched
MAX_PENDING = 200              # refuse new jobs beyond this many waiting
QUEUE_KEY = "analyzer:queue"
JOB_KEY = "analyzer:job:"


class QueueFull(Exception):
    pass


def _execute(payload):
    """Run one job payload; returns the result dict. Raises on bad input or analyzer failure."""
    if payload.get("kind") == "github_pr":
        import github_pr
        return github_pr.run_job(payload)
    return run_analysis(
        payload["code"], payload["language"],
        run_bug=payload["run_bug"], run_complex=payload["run_complex"],
        run_security=payload["run_security"], run_ml=payload["run_ml"],
    )


def new_job_id():
    return secrets.token_urlsafe(16)


class RedisJobs:
    """Queue kept in Redis. `client` is a redis.Redis (decode_responses=True)."""

    def __init__(self, client, ttl=JOB_TTL_SECONDS, max_pending=MAX_PENDING):
        self.r = client
        self.ttl = ttl
        self.max_pending = max_pending

    def submit(self, payload):
        if self.r.llen(QUEUE_KEY) >= self.max_pending:
            raise QueueFull()
        job_id = new_job_id()
        key = JOB_KEY + job_id
        pipe = self.r.pipeline()
        pipe.hset(key, mapping={"status": "queued", "payload": json.dumps(payload)})
        pipe.expire(key, self.ttl)
        pipe.rpush(QUEUE_KEY, job_id)
        pipe.execute()
        return job_id

    def status(self, job_id):
        data = self.r.hgetall(JOB_KEY + job_id)
        if not data:
            return None
        out = {"status": data["status"]}
        if data["status"] == "done":
            out["result"] = json.loads(data["result"])
        elif data["status"] == "failed":
            out["error"] = data.get("error", "Analysis failed.")
        return out

    # ---- worker side ----
    def work_once(self, timeout=5):
        """Take one job off the queue and run it. Returns True if a job was handled."""
        item = self.r.blpop(QUEUE_KEY, timeout=timeout)
        if item is None:
            return False
        job_id = item[1]
        key = JOB_KEY + job_id
        raw = self.r.hget(key, "payload")
        if raw is None:                      # expired while waiting
            return True
        self.r.hset(key, "status", "running")
        try:
            result = _execute(json.loads(raw))
            self.r.hset(key, mapping={"status": "done", "result": json.dumps(result)})
        except Exception:                    # never include the code or traceback text in the record
            log.error("job failed: %s", safelog.where(sys.exc_info()[1]), extra={"job_id": job_id})
            self.r.hset(key, mapping={"status": "failed", "error": "The analyzer could not process this code."})
        finally:
            self.r.hdel(key, "payload")      # the code is no longer needed
            self.r.expire(key, self.ttl)
        return True

    def ping(self):
        return bool(self.r.ping())


class LocalJobs:
    """Same interface, no Redis: a thread pool and a dict in this process."""

    def __init__(self, ttl=JOB_TTL_SECONDS, max_pending=MAX_PENDING, workers=2):
        self.ttl = ttl
        self.max_pending = max_pending
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="job")
        self.jobs = {}
        self.lock = threading.Lock()

    def _sweep(self):
        now = time.time()
        for job_id in [j for j, v in self.jobs.items() if v.get("expires") and v["expires"] < now]:
            del self.jobs[job_id]

    def submit(self, payload):
        with self.lock:
            self._sweep()
            if sum(1 for v in self.jobs.values() if v["status"] in ("queued", "running")) >= self.max_pending:
                raise QueueFull()
            job_id = new_job_id()
            self.jobs[job_id] = {"status": "queued"}
        self.pool.submit(self._run, job_id, payload)
        return job_id

    def _run(self, job_id, payload):
        with self.lock:
            self.jobs[job_id]["status"] = "running"
        try:
            result = _execute(payload)
            update = {"status": "done", "result": result}
        except Exception:
            log.error("job failed: %s", safelog.where(sys.exc_info()[1]), extra={"job_id": job_id})
            update = {"status": "failed", "error": "The analyzer could not process this code."}
        with self.lock:
            self.jobs[job_id].update(update, expires=time.time() + self.ttl)

    def status(self, job_id):
        with self.lock:
            self._sweep()
            v = self.jobs.get(job_id)
            if v is None:
                return None
            return {k: v[k] for k in ("status", "result", "error") if k in v}

    def ping(self):
        return True


def make_jobs(redis_url=None):
    """Redis-backed when a URL is given, otherwise in-process."""
    if redis_url:
        import redis
        return RedisJobs(redis.Redis.from_url(redis_url, decode_responses=True))
    return LocalJobs()
