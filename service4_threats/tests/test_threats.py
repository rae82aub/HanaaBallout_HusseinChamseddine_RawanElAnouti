from datetime import timedelta
import pytest

URL = "/Hussein-Chamseddine/threats"
THREAT = dict(threat_type="Domain", threat_value=" Example.ORG ", description="Example",
              severity="High", source="Fixture")


@pytest.fixture
def service(sandbox):
    return sandbox.load("service4_threats")


@pytest.mark.parametrize(("kind", "value", "valid"), [
    ("IP Address", "192.0.2.1", True),
    ("IP Address", "2001:db8::1", True),
    ("IP Address", "999.0.0.1", False),
    ("Domain", "Example.ORG", True),
    ("Domain", "-example.org", False),
    ("File Hash", "a" * 64, True),
    ("File Hash", "z" * 32, False),
    ("Other", " ", False),
])
def test_indicator_validation(service, kind, value, valid):
    assert (service.validate_threat_value(kind, value) is None) == valid


def test_remove_whitespace_and_normalize_domain(service):
    assert service.normalize_threat_value("Domain", " Example.ORG ") == "example.org"


def test_crud_search_and_duplicate(service, auth):
    client = service.app.test_client()
    admin = auth(service.app)
    analyst = auth(service.app, 2)
    created = client.post(URL, json=THREAT, headers=admin)
    assert created.status_code == 201
    threat = created.json["threat"]
    item_url = f"{URL}/{threat['threat_id']}"
    assert threat["threat_value"] == "example.org"
    assert client.post(URL, json=THREAT, headers=admin).status_code == 409
    assert client.get(URL, headers=analyst).json["count"] == 1
    assert client.get(f"{URL}/search?source=Fixt", headers=analyst).json["threats"] == [threat]
    assert client.get(item_url, headers=analyst).json["threat"] == threat
    updated = client.put(item_url, json={"severity": "Critical"}, headers=admin)
    assert updated.json["threat"]["severity"] == "Critical"
    assert client.delete(item_url, headers=admin).status_code == 200
    assert client.get(item_url, headers=analyst).status_code == 404


@pytest.mark.parametrize("body", [[], {}, dict(THREAT, severity="Severe"),
                                 dict(THREAT, threat_value="invalid")])
def test_rejects_invalid_create(service, auth, body):
    assert service.app.test_client().post(URL, json=body, headers=auth(service.app)).status_code == 400


def test_permissions_and_search_filters(service, auth):
    client = service.app.test_client()
    assert client.get(URL).status_code == 401
    assert client.get(URL, headers=auth(service.app, 3)).status_code == 403
    assert client.post(URL, json=THREAT, headers=auth(service.app, 2)).status_code == 403
    for query in ("", "?unknown=1", "?source=", "?severity=Severe"):
        assert client.get(f"{URL}/search{query}", headers=auth(service.app)).status_code == 400


def test_invalid_and_expired_tokens(service, auth):
    client = service.app.test_client()
    for headers in (
        {"Authorization": "Bearer malformed"},
        auth(service.app, expires_delta=timedelta(seconds=-10)),
    ):
        response = client.get(URL, headers=headers)
        assert response.status_code == 401
        assert response.json == {"message": "Valid authentication credentials are required"}


def test_database_error_does_not_expose_details(service, auth, monkeypatch):
    def fail():
        raise RuntimeError("private file path")
    monkeypatch.setattr(service, "get_db_connection", fail)
    result = service.app.test_client().get(URL, headers=auth(service.app))
    assert (result.status_code, result.json) == (500, {"message": "Internal server error"})
