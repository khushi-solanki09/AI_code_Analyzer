"""Background jobs: Redis-backed queue (fakeredis, and a real Redis when TEST_REDIS_URL is set)
and the in-process fallback."""

import os
import time

import fakeredis
import pytest
import redis

import jobs
from app import create_app

CODE = "import os\nos.system('ls ' + input())\n"
BODY = {"code": CODE, "language": "Python"}


def _redis_backends():
    out = [("fake", lambda: fakeredis.FakeRedis(decode_responses=True))]
    url = os.environ.get("TEST_REDIS_URL")
    if url:
        out.append(("real", lambda: redis.Redis.from_url(url, decode_responses=True)))
    return out


@pytest.fixture(params=_redis_backends(), ids=lambda p: p[0])
def rjobs(request):
    client = request.param[1]()
    client.flushdb()
    return jobs.RedisJobs(client, ttl=60, max_pending=3)


def _wait(app_client, job_id, want="done", tries=100):
    for _ in range(tries):
        r = app_client.get("/jobs/" + job_id)
        if r.get_json()["status"] == want:
            return r.get_json()
        time.sleep(0.05)
    raise AssertionError("job did not reach %s: %s" % (want, r.get_json()))


# ---------- Redis queue ----------

def test_redis_job_goes_queued_then_done(rjobs):
    client = create_app(rate_limit_enabled=False, job_queue=rjobs).test_client()
    r = client.post("/jobs", json=BODY)
    assert r.status_code == 202
    body = r.get_json()
    assert body["status"] == "queued" and r.headers["Location"] == "/jobs/" + body["job_id"]
    assert client.get("/jobs/" + body["job_id"]).get_json() == {"status": "queued"}
    assert rjobs.work_once(timeout=1) is True        # the worker takes it
    done = client.get("/jobs/" + body["job_id"]).get_json()
    assert done["status"] == "done"
    assert done["result"]["bug_summary"]["high"] >= 1
    assert done["result"]["language"] == "Python"


def test_job_result_matches_direct_analyze(rjobs):
    client = create_app(rate_limit_enabled=False, job_queue=rjobs).test_client()
    job_id = client.post("/jobs", json=BODY).get_json()["job_id"]
    rjobs.work_once(timeout=1)
    via_job = client.get("/jobs/" + job_id).get_json()["result"]
    direct = client.post("/analyze", json=BODY).get_json()
    assert via_job == direct


def test_code_is_removed_from_redis_after_the_job(rjobs):
    client = create_app(rate_limit_enabled=False, job_queue=rjobs).test_client()
    job_id = client.post("/jobs", json=BODY).get_json()["job_id"]
    key = jobs.JOB_KEY + job_id
    assert "os.system" in rjobs.r.hget(key, "payload")   # waiting: needed
    rjobs.work_once(timeout=1)
    assert rjobs.r.hget(key, "payload") is None          # finished: gone
    assert rjobs.r.ttl(key) > 0                          # and the record expires


def test_job_records_expire(rjobs):
    client = create_app(rate_limit_enabled=False, job_queue=rjobs).test_client()
    job_id = client.post("/jobs", json=BODY).get_json()["job_id"]
    assert 0 < rjobs.r.ttl(jobs.JOB_KEY + job_id) <= 60


def test_failed_job_reports_a_generic_error(rjobs, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("secret internal detail with os.system")

    monkeypatch.setattr(jobs, "run_analysis", boom)
    client = create_app(rate_limit_enabled=False, job_queue=rjobs).test_client()
    job_id = client.post("/jobs", json=BODY).get_json()["job_id"]
    rjobs.work_once(timeout=1)
    info = client.get("/jobs/" + job_id).get_json()
    assert info == {"status": "failed", "error": "The analyzer could not process this code."}
    assert rjobs.r.hget(jobs.JOB_KEY + job_id, "payload") is None


def test_queue_full_returns_503(rjobs):
    client = create_app(rate_limit_enabled=False, job_queue=rjobs).test_client()
    for _ in range(3):
        assert client.post("/jobs", json=BODY).status_code == 202
    r = client.post("/jobs", json=BODY)
    assert r.status_code == 503 and "Too many" in r.get_json()["error"]


def test_worker_with_empty_queue_returns_false(rjobs):
    assert rjobs.work_once(timeout=1) is False


def test_expired_job_is_skipped_by_worker(rjobs):
    job_id = rjobs.submit({"code": CODE, "language": "python", "run_bug": True, "run_complex": True,
                           "run_security": True, "run_ml": True})
    rjobs.r.delete(jobs.JOB_KEY + job_id)
    assert rjobs.work_once(timeout=1) is True
    assert rjobs.status(job_id) is None


def test_redis_down_gives_503_not_a_crash(monkeypatch):
    class Dead:
        def llen(self, *_):
            raise redis.ConnectionError("down")

        def hgetall(self, *_):
            raise redis.ConnectionError("down")

    client = create_app(rate_limit_enabled=False, job_queue=jobs.RedisJobs(Dead())).test_client()
    assert client.post("/jobs", json=BODY).status_code == 503
    assert client.get("/jobs/" + "a" * 22).status_code == 503


# ---------- in-process fallback ----------

def test_local_jobs_work_without_redis():
    client = create_app(rate_limit_enabled=False, job_queue=jobs.LocalJobs()).test_client()
    job_id = client.post("/jobs", json=BODY).get_json()["job_id"]
    done = _wait(client, job_id)
    assert done["result"]["bug_summary"]["high"] >= 1


def test_local_jobs_expire():
    q = jobs.LocalJobs(ttl=0)
    client = create_app(rate_limit_enabled=False, job_queue=q).test_client()
    job_id = client.post("/jobs", json=BODY).get_json()["job_id"]
    for _ in range(100):
        if q.jobs.get(job_id, {}).get("status") == "done":
            break
        time.sleep(0.05)
    time.sleep(0.01)
    assert client.get("/jobs/" + job_id).status_code == 404


def test_local_jobs_failure(monkeypatch):
    monkeypatch.setattr(jobs, "run_analysis", lambda *a, **k: 1 / 0)
    client = create_app(rate_limit_enabled=False, job_queue=jobs.LocalJobs()).test_client()
    job_id = client.post("/jobs", json=BODY).get_json()["job_id"]
    assert _wait(client, job_id, "failed")["error"] == "The analyzer could not process this code."


def test_local_queue_full():
    q = jobs.LocalJobs(max_pending=0)
    client = create_app(rate_limit_enabled=False, job_queue=q).test_client()
    assert client.post("/jobs", json=BODY).status_code == 503


def test_app_uses_local_jobs_when_no_redis_url(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert isinstance(create_app(rate_limit_enabled=False).jobs, jobs.LocalJobs)


def test_make_jobs_builds_redis_queue_from_url():
    q = jobs.make_jobs("redis://localhost:6399/0")     # client is lazy: nothing connects yet
    assert isinstance(q, jobs.RedisJobs)


# ---------- request checks (same rules as /analyze) ----------

@pytest.fixture
def client():
    return create_app(rate_limit_enabled=False, job_queue=jobs.LocalJobs()).test_client()


def test_job_input_is_validated_like_analyze(client):
    assert client.post("/jobs", json={"code": "", "language": "Python"}).status_code == 400
    assert client.post("/jobs", json={"code": "x", "language": "Cobol"}).status_code == 400
    assert client.post("/jobs", json={"code": "x" * 60001, "language": "Python"}).status_code == 413
    assert client.post("/jobs", data="not json").status_code == 400


def test_jobs_do_not_support_save(client):
    r = client.post("/jobs", json={**BODY, "save": True})
    assert r.status_code == 400 and "save" in r.get_json()["error"]


def test_unknown_or_malformed_job_ids_are_404(client):
    assert client.get("/jobs/" + "A" * 22).status_code == 404
    assert client.get("/jobs/short").status_code == 404
    assert client.get("/jobs/%24%7Bjndi").status_code == 404


def test_job_submit_is_rate_limited():
    c = create_app(analyze_limit="2 per minute", rate_limit_enabled=True, job_queue=jobs.LocalJobs()).test_client()
    codes = [c.post("/jobs", json=BODY).status_code for _ in range(3)]
    assert codes == [202, 202, 429]


def test_job_ids_are_unguessable_and_unique(client):
    ids = {client.post("/jobs", json=BODY).get_json()["job_id"] for _ in range(20)}
    assert len(ids) == 20 and all(len(i) >= 22 for i in ids)


def test_code_is_not_logged(client, capsys):
    client.post("/jobs", json={"code": "SECRET_MARKER_123 = 1", "language": "Python"})
    time.sleep(0.3)
    out = capsys.readouterr()
    assert "SECRET_MARKER_123" not in out.out + out.err
