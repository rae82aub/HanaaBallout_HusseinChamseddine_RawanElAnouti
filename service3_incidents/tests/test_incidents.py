import pytest
from flask_jwt_extended import create_access_token


@pytest.fixture
def admin_headers(client):
    with client.application.app_context():
        token = create_access_token(identity="1")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def employee_headers(client):
    with client.application.app_context():
        token = create_access_token(identity="3")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def valid_incident():
    return {
        "title": "Suspicious Login Attempt",
        "description": "Multiple failed login attempts detected.",
        "category": "Unauthorized access",
        "severity": "High",
        "affected_asset": 1
    }


def test_create_without_token(client, valid_incident):
    response = client.post(
        "/Rawan-El-Anouti/incidents",
        json=valid_incident
    )
    assert response.status_code == 401


def test_create_missing_title(client, admin_headers, valid_incident):
    valid_incident.pop("title")

    response = client.post(
        "/Rawan-El-Anouti/incidents",
        json=valid_incident,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_invalid_severity(client, admin_headers, valid_incident):
    valid_incident["severity"] = "Extreme"

    response = client.post(
        "/Rawan-El-Anouti/incidents",
        json=valid_incident,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_invalid_asset_id(client, admin_headers, valid_incident):
    valid_incident["affected_asset"] = -1

    response = client.post(
        "/Rawan-El-Anouti/incidents",
        json=valid_incident,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_incident_success(client, admin_headers, valid_incident):
    response = client.post(
        "/Rawan-El-Anouti/incidents",
        json=valid_incident,
        headers=admin_headers
    )

    assert response.status_code == 201

    data = response.get_json()
    assert data["message"] == "Incident created successfully"
    assert data["incident"]["title"] == valid_incident["title"]
    assert data["incident"]["status"] == "Open"


def test_employee_can_create_incident(
    client, employee_headers, valid_incident
):
    response = client.post(
        "/Rawan-El-Anouti/incidents",
        json=valid_incident,
        headers=employee_headers
    )
    assert response.status_code == 201

def test_retrieve_incidents_without_token(client):
    response = client.get(
        "/Rawan-El-Anouti/incidents"
    )
    assert response.status_code == 401


def test_retrieve_all_incidents(client, admin_headers):
    response = client.get(
        "/Rawan-El-Anouti/incidents",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.is_json


def test_retrieve_nonexistent_incident(client, admin_headers):
    response = client.get(
        "/Rawan-El-Anouti/incidents/99999",
        headers=admin_headers
    )

    assert response.status_code == 404

@pytest.fixture
def created_incident(client, admin_headers, valid_incident):
    response = client.post(
        "/Rawan-El-Anouti/incidents",
        json=valid_incident,
        headers=admin_headers
    )
    assert response.status_code == 201
    return response.get_json()["incident"]["incident_id"]


def test_employee_cannot_assign(
    client, employee_headers, created_incident
):
    response = client.put(
        f"/Rawan-El-Anouti/incidents/{created_incident}/assign",
        json={"analyst_id": 2},
        headers=employee_headers
    )
    assert response.status_code == 403


def test_assign_invalid_analyst(
    client, admin_headers, created_incident
):
    response = client.put(
        f"/Rawan-El-Anouti/incidents/{created_incident}/assign",
        json={"analyst_id": 3},
        headers=admin_headers
    )
    assert response.status_code == 400


def test_assign_nonexistent_analyst(
    client, admin_headers, created_incident
):
    response = client.put(
        f"/Rawan-El-Anouti/incidents/{created_incident}/assign",
        json={"analyst_id": 9999},
        headers=admin_headers
    )
    assert response.status_code == 404


def test_assign_incident_success(
    client, admin_headers, created_incident, monkeypatch
):
    import app as incident_app

    # Prevent real notification requests during testing.
    monkeypatch.setattr(
        incident_app,
        "notify_analyst_assignment",
        lambda *args, **kwargs: None
    )

    response = client.put(
        f"/Rawan-El-Anouti/incidents/{created_incident}/assign",
        json={"analyst_id": 2},
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.get_json()["incident"]["assigned_analyst_id"] == 2


def test_invalid_status_transition(
    client, admin_headers, created_incident
):
    response = client.put(
        f"/Rawan-El-Anouti/incidents/{created_incident}/status",
        json={"status": "Closed"},
        headers=admin_headers
    )
    assert response.status_code == 400


def test_valid_status_transition(
    client, admin_headers, created_incident
):
    response = client.put(
        f"/Rawan-El-Anouti/incidents/{created_incident}/status",
        json={"status": "Under Investigation"},
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.get_json()["incident"]["status"] == "Under Investigation"

@pytest.fixture
def analyst_headers(client):
    with client.application.app_context():
        token = create_access_token(identity="2")
    return {"Authorization": f"Bearer {token}"}


def test_employee_cannot_add_note(
    client, employee_headers, created_incident
):
    response = client.post(
        f"/Rawan-El-Anouti/incidents/{created_incident}/notes",
        json={"note_content": "Investigation started"},
        headers=employee_headers
    )
    assert response.status_code == 403


def test_add_note_missing_content(
    client, admin_headers, created_incident
):
    response = client.post(
        f"/Rawan-El-Anouti/incidents/{created_incident}/notes",
        json={},
        headers=admin_headers
    )
    assert response.status_code == 400


def test_add_note_to_nonexistent_incident(client, admin_headers):
    response = client.post(
        "/Rawan-El-Anouti/incidents/99999/notes",
        json={"note_content": "Test investigation note"},
        headers=admin_headers
    )
    assert response.status_code == 404


def test_admin_add_note_success(
    client, admin_headers, created_incident
):
    response = client.post(
        f"/Rawan-El-Anouti/incidents/{created_incident}/notes",
        json={"note_content": "Suspicious activity confirmed"},
        headers=admin_headers
    )

    assert response.status_code == 201
    data = response.get_json()
    assert data["message"] == "Investigation note added successfully"
    assert len(data["incident"]["investigation_notes"]) == 1


def test_analyst_add_note_success(
    client, analyst_headers, created_incident
):
    response = client.post(
        f"/Rawan-El-Anouti/incidents/{created_incident}/notes",
        json={"note_content": "Analyzing suspicious login attempts"},
        headers=analyst_headers
    )

    assert response.status_code == 201
    assert response.get_json()["message"] == "Investigation note added successfully"

def test_pagination_success(client, admin_headers, valid_incident):
    for i in range(5):
        incident = valid_incident.copy()
        incident["title"] = f"Test Incident {i}"
        response = client.post(
            "/Rawan-El-Anouti/incidents",
            json=incident,
            headers=admin_headers
        )
        assert response.status_code == 201

    response = client.get(
        "/Rawan-El-Anouti/incidents?page=1&limit=2",
        headers=admin_headers
    )

    assert response.status_code == 200
    data = response.get_json()
    assert len(data["incidents"]) == 2
    assert data["pagination"]["total"] == 5
    assert data["pagination"]["total_pages"] == 3


def test_pagination_second_page(client, admin_headers, valid_incident):
    for i in range(3):
        incident = valid_incident.copy()
        incident["title"] = f"Incident {i}"
        client.post(
            "/Rawan-El-Anouti/incidents",
            json=incident,
            headers=admin_headers
        )

    response = client.get(
        "/Rawan-El-Anouti/incidents?page=2&limit=2",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert len(response.get_json()["incidents"]) == 1


def test_pagination_invalid_page(client, admin_headers):
    response = client.get(
        "/Rawan-El-Anouti/incidents?page=0&limit=10",
        headers=admin_headers
    )
    assert response.status_code == 400


def test_pagination_invalid_limit(client, admin_headers):
    response = client.get(
        "/Rawan-El-Anouti/incidents?page=1&limit=200",
        headers=admin_headers
    )
    assert response.status_code == 400

from unittest.mock import patch


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "healthy"


def test_readiness_success(client):
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ready"


def test_readiness_database_failure(client):
    with patch(
        "app.get_users_connection",
        side_effect=OSError("Simulated database failure")
    ):
        response = client.get("/ready")

    assert response.status_code == 503
    assert response.get_json()["status"] == "not_ready"



def test_internal_server_error_returns_safe_json(client):
    """Test a real HTTP 500 response without exposing internal details."""
    from unittest.mock import patch

    app = client.application

    def raise_unexpected_error(*args, **kwargs):
        raise RuntimeError("SECRET_DATABASE_DETAIL")

    # Replace an existing view temporarily, rather than registering
    # a new route after Flask has started handling requests.
    endpoint = next(
        rule.endpoint
        for rule in app.url_map.iter_rules()
        if rule.rule == "/health"
    )

    with patch.dict(app.config, {
        "TESTING": False,
        "PROPAGATE_EXCEPTIONS": False,
    }):
        with patch.dict(
            app.view_functions,
            {endpoint: raise_unexpected_error},
        ):
            response = client.get("/health")

    assert response.status_code == 500
    assert response.is_json
    assert response.get_json()["error"] == "Internal Server Error"
    assert b"SECRET_DATABASE_DETAIL" not in response.data
