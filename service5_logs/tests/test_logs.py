import sqlite3

import pytest

URL = "/Hussein-Chamseddine/logs"
LOG = dict(user_id=2, action="Login", description="Fixture activity",
           severity="Information", related_service="User Management")


@pytest.fixture
def service(sandbox):
    return sandbox.load("service5_logs")


def test_user_lookup(service):
    assert service.user_exists(2)
    assert not service.user_exists(9000)


def test_database_rejects_unknown_severity(service):
    connection = service.get_db_connection()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO logs (user_id, action, description, severity, related_service) "
                "VALUES (2, 'Login', 'Example', 'Invalid', 'Fixture')"
            )
    finally:
        connection.close()


def test_create_list_search_get_and_delete(service, auth):
    client = service.app.test_client()
    admin = auth(service.app)
    auditor = auth(service.app, 4)
    created = client.post(URL, json=LOG, headers=admin)
    assert created.status_code == 201
    log = created.json["log"]
    item_url = f"{URL}/{log['log_id']}"
    assert client.get(URL, headers=auditor).json["logs"] == [log]
    assert client.get(f"{URL}/search?user=2&action=Log", headers=auditor).json["logs"] == [log]
    assert client.get(f"{URL}/user/2", headers=auditor).json["logs"] == [log]
    assert client.get(item_url, headers=auditor).json["log"] == log
    assert client.delete(item_url, headers=auditor).status_code == 403
    assert client.delete(item_url, headers=admin).status_code == 200
    assert client.get(item_url, headers=auditor).status_code == 404


@pytest.mark.parametrize(("body", "status"), [
    ([], 400), ({}, 400), (dict(LOG, user_id=0), 400), (dict(LOG, user_id="x"), 400),
    (dict(LOG, user_id=999), 404), (dict(LOG, severity="Urgent"), 400),
    (dict(LOG, action=["bad"]), 400),
])
def test_invalid_records(service, auth, body, status):
    assert service.app.test_client().post(URL, json=body, headers=auth(service.app)).status_code == status


def test_permissions_and_filters(service, auth):
    client = service.app.test_client()
    assert client.get(URL).status_code == 401
    assert client.get(URL, headers=auth(service.app, 2)).status_code == 403
    assert client.get(f"{URL}/search?user_id=2", headers=auth(service.app, 2)).status_code == 200
    for query in ("", "?unknown=1", "?action=", "?severity=Severe", "?user=-1"):
        assert client.get(f"{URL}/search{query}", headers=auth(service.app)).status_code == 400
    assert client.get(f"{URL}/user/999", headers=auth(service.app)).status_code == 404


@pytest.mark.parametrize("bad", [True, 2.3, "²", "100000000000000000000", -3])
def test_positive_integral_ids(service, auth, bad):
    with pytest.raises(ValueError):
        service.parse_user_id(bad)
    assert service.app.test_client().post(
        URL, json=dict(LOG, user_id=bad), headers=auth(service.app)
    ).status_code == 400


@pytest.mark.parametrize(("error", "expected", "message"), [
    (RuntimeError("private location"), 500, "Internal server error"),
    (sqlite3.OperationalError("database is locked"), 503,
     "A required service is temporarily unavailable"),
])
def test_storage_errors_have_safe_messages(service, auth, monkeypatch, error, expected, message):
    def fail():
        raise error
    monkeypatch.setattr(service, "get_db_connection", fail)
    result = service.app.test_client().get(URL, headers=auth(service.app))
    assert (result.status_code, result.json) == (expected, {"message": message})
