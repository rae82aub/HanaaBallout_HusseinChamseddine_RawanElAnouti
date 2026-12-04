from concurrent.futures import ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace

import pytest

ASSETS = "/Hussein-Chamseddine/reports/assets"


@pytest.fixture
def service(sandbox, monkeypatch):
    monkeypatch.setenv("REPORT_FAILURE_THRESHOLD", "2")
    monkeypatch.setenv("REPORT_RECOVERY_SECONDS", "5")
    monkeypatch.setenv("REPORT_TIMEOUT_SECONDS", "0.75")
    monkeypatch.setenv("REPORT_SQLITE_FALLBACK", "0")
    return sandbox.load("service6_reports")


def test_timeouts_open_circuit_and_successful_probe_closes(service, auth, monkeypatch):
    now = [100]
    breaker = service.BREAKERS[service.ASSETS_API]
    breaker.clock = lambda: now[0]
    running = [False]
    calls = []

    def request(url, headers, timeout):
        calls.append(url)
        assert timeout == 0.75
        if not running[0]:
            raise service.requests.Timeout()
        assert breaker.state == "half-open"
        return SimpleNamespace(status_code=200, json=lambda: {"assets": []})

    monkeypatch.setattr(service.requests, "get", request)
    client = service.app.test_client()
    headers = auth(service.app, 4)
    assert breaker.state == "closed"
    assert client.get(ASSETS, headers=headers).status_code == 503
    assert breaker.state == "closed"
    assert client.get(ASSETS, headers=headers).status_code == 503
    assert breaker.state == "open"
    assert client.get(ASSETS, headers=headers).status_code == 503
    assert calls == [service.ASSETS_API] * 2
    assert service.BREAKERS[service.INCIDENTS_API].state == "closed"
    now[0] += 5
    running[0] = True
    assert client.get(ASSETS, headers=headers).status_code == 200
    assert breaker.state == "closed"


def test_only_one_half_open_probe_and_failed_probe_reopens(service):
    from circuit import CircuitOpen
    from service_errors import DependencyUnavailable

    now = [100]
    breaker = service.BREAKERS[service.ASSETS_API]
    breaker.clock = lambda: now[0]
    barrier = Event()
    release = Event()

    def unavailable():
        raise DependencyUnavailable("fixture")

    for _ in range(2):
        with pytest.raises(DependencyUnavailable):
            breaker.call(unavailable)

    now[0] += 5

    def probe():
        barrier.set()
        assert release.wait(timeout=3)
        unavailable()

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(breaker.call, probe)
        try:
            assert barrier.wait(timeout=3)
            assert breaker.state == "half-open"
            with pytest.raises(CircuitOpen):
                breaker.call(lambda: None)
        finally:
            release.set()
        with pytest.raises(DependencyUnavailable):
            future.result()
    assert breaker.state == "open"
