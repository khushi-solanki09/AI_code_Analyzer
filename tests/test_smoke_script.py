"""The deployment smoke test, run against the real app served over HTTP."""

import importlib.util
import pathlib
import threading

import pytest
from werkzeug.serving import make_server

from app import create_app

spec = importlib.util.spec_from_file_location("smoke_test", pathlib.Path(__file__).parent.parent / "scripts" / "smoke_test.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


@pytest.fixture
def base_url():
    app = create_app(rate_limit_enabled=False, database_url="sqlite://")
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % server.server_port
    server.shutdown()


def test_smoke_test_passes_against_the_app(base_url):
    results = smoke.run(base_url, log=lambda *_: None)
    failed = [r for r in results if not r[1]]
    assert failed == [] and len(results) >= 12


def test_smoke_test_can_skip_the_account_steps(base_url):
    names = [r[0] for r in smoke.run(base_url, account=False, log=lambda *_: None)]
    assert not any("register" in n or "login" in n for n in names)


def test_smoke_test_reports_failure_for_a_dead_server(monkeypatch):
    monkeypatch.setattr(smoke, "wait_until_awake", lambda *_a, **_k: False)
    results = smoke.run("http://127.0.0.1:1", log=lambda *_: None)
    assert results[0][1] is False and len(results) == 1
