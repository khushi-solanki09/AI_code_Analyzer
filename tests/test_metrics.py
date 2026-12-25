"""Metrics endpoint and the load-test helper."""

import pytest

import loadtest
from app import create_app

BODY = {"code": "import os\nos.system(input())\n", "language": "Python"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("METRICS_TOKEN", "m-secret")
    return create_app(rate_limit_enabled=False).test_client()


def scrape(client, token="m-secret", query=""):
    return client.get("/metrics" + query, headers={"Authorization": "Bearer " + token} if token else {})


def test_metrics_are_off_without_a_token(monkeypatch):
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    assert create_app(rate_limit_enabled=False).test_client().get("/metrics").status_code == 404


def test_metrics_need_the_right_token(client):
    assert scrape(client, token=None).status_code == 401
    assert scrape(client, token="wrong").status_code == 401
    assert scrape(client).status_code == 200


def test_requests_and_findings_are_counted(client):
    client.post("/analyze", json=BODY)
    client.post("/analyze", json={"code": "", "language": "Python"})
    text = scrape(client).get_data(as_text=True)
    assert 'analyzer_http_requests_total{method="POST",route="/analyze",status="200"} 1' in text
    assert 'analyzer_http_requests_total{method="POST",route="/analyze",status="400"} 1' in text
    assert 'analyzer_findings_total{severity="HIGH"}' in text
    assert 'analyzer_http_request_seconds_count{route="/analyze"} 2' in text
    assert 'le="+Inf"' in text and "analyzer_uptime_seconds" in text


def test_unknown_paths_share_one_label_so_labels_cannot_explode(client):
    for i in range(5):
        client.get("/random-%d" % i)
    text = scrape(client).get_data(as_text=True)
    assert 'route="unmatched"' in text and "random-" not in text


def test_job_counter_and_json_view(client):
    client.post("/jobs", json=BODY)
    snap = scrape(client, query="?format=json").get_json()
    assert snap["counters"]["jobs_submitted_total"] == 1 and snap["requests"] >= 1


def test_code_never_appears_in_metrics(client):
    client.post("/analyze", json={"code": "SECRET_MARKER_999 = 1", "language": "Python"})
    assert "SECRET_MARKER_999" not in scrape(client).get_data(as_text=True)


def test_percentiles_and_summary():
    vals = [i / 1000 for i in range(1, 101)]
    assert loadtest.percentile(vals, 50) == pytest.approx(0.05, abs=0.002)
    assert loadtest.percentile(vals, 99) == pytest.approx(0.099, abs=0.002)
    assert loadtest.percentile([], 95) == 0.0
    s = loadtest.summarize([(200, 0.01), (200, 0.02), (429, 0.001), (0, 0.5)], 2.0, 4)
    assert s["requests"] == 4 and s["ok"] == 2 and s["errors"] == {429: 1, 0: 1} and s["requests_per_second"] == 2.0
