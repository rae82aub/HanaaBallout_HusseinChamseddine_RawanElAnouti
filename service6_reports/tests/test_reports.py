import sqlite3
from types import SimpleNamespace

import pytest

URL = "/Hussein-Chamseddine/reports"


@pytest.fixture
def service(sandbox):
    return sandbox.load("service6_reports")


def test_group_counts(service):
    assert service.group_counts([{"severity": "High"}, {}, {"severity": "High"}],
                                "severity") == {"High": 2, "Unknown": 1}


def test_inconsistent_schema_raises(service, tmp_path):
    path = tmp_path / "empty.db"
    sqlite3.connect(path).close()
    with pytest.raises(sqlite3.OperationalError):
        service.read_table(path, "SELECT * FROM absent")


def test_upstream_list_and_auth_forwarding(service, monkeypatch):
    def response(url, headers, timeout):
        assert url == service.INCIDENTS_API
        assert headers == {"Authorization": "Bearer fixture"}
        assert timeout > 0
        return SimpleNamespace(status_code=200, json=lambda: {"incidents": [{}]})

    monkeypatch.setattr(service.requests, "get", response)
    with service.app.test_request_context(headers={"Authorization": "Bearer fixture"}):
        assert service.fetch_api_list(service.INCIDENTS_API, "incidents") == [{}]


def test_reports_return_expected_totals(service, auth, monkeypatch):
    datasets = {
        "users": [{"user_id": 1}],
        "assets": [{"asset_type": "Server", "criticality_level": "Critical"}],
        "incidents": [{"status": "Open", "severity": "High"}, {"status": "Closed"}],
        "vulnerabilities": [{"status": "Open", "severity_level": "Critical"}],
        "threats": [{"threat_id": 1, "severity": "Critical", "threat_type": "Domain"}],
    }
    for key, rows in datasets.items():
        monkeypatch.setattr(service, f"collect_{key}", lambda rows=rows: rows)
    monkeypatch.setattr(service, "collect_log_actions", lambda: ["Login succeeded", "Failed login", "Update"])
    client = service.app.test_client()
    auditor = auth(service.app, 4)
    summary = client.get(f"{URL}/summary", headers=auditor)
    assert summary.status_code == 200
    assert summary.json["report"] == dict(users=1, assets=1, open_incidents=1, critical_threats=1)
    for route, key, expected in [
        ("assets", "critical_assets", 1), ("incidents", "total_incidents", 2),
        ("vulnerabilities", "critical_vulnerabilities", 1),
        ("threats", "total_threats", 1), ("activity", "failed_login_attempts", 1),
    ]:
        result = client.get(f"{URL}/{route}", headers=auditor)
        assert result.status_code == 200
        assert result.json["report"][key] == expected


def test_permissions_and_missing_route(service, auth):
    client = service.app.test_client()
    assert client.get(f"{URL}/summary").status_code == 401
    assert client.get(f"{URL}/summary", headers=auth(service.app, 3)).status_code == 403
    assert client.get(f"{URL}/unknown", headers=auth(service.app)).status_code == 404


def test_timeout_and_missing_fallback_returns_503(service, auth, monkeypatch, tmp_path):
    def timeout(*args, **kwargs):
        raise service.requests.Timeout()
    monkeypatch.setattr(service.requests, "get", timeout)
    monkeypatch.setattr(service, "ASSETS_DB", tmp_path / "missing.db")
    response = service.app.test_client().get(f"{URL}/assets", headers=auth(service.app))
    assert response.status_code == 503
    assert response.json == {"message": "A required service is temporarily unavailable"}


def test_usable_fallback_is_disclosed(service, auth, monkeypatch, tmp_path):
    def timeout(*args, **kwargs):
        raise service.requests.Timeout()
    monkeypatch.setattr(service.requests, "get", timeout)
    path = tmp_path / "assets.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE assets (asset_type TEXT, criticality_level TEXT)")
    connection.close()
    monkeypatch.setattr(service, "ASSETS_DB", path)
    response = service.app.test_client().get(f"{URL}/assets", headers=auth(service.app))
    assert response.status_code == 200
    assert response.json["report"]["total_assets"] == 0
    assert response.headers["X-Report-Data-Source"] == "sqlite-fallback"


@pytest.mark.parametrize("value", ["0", "101", "", "abc", "²"])
def test_invalid_limit(service, auth, value):
    response = service.app.test_client().get(
        f"{URL}/activity", query_string={"limit": value}, headers=auth(service.app)
    )
    assert response.status_code == 400
