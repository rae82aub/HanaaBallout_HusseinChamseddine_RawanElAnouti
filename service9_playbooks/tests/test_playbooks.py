import pytest
from flask_jwt_extended import create_access_token

PREFIX = "/Rawan-El-Anouti"


@pytest.fixture
def admin_headers(client):
    with client.application.app_context():
        token = create_access_token(identity="1")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def analyst_headers(client):
    with client.application.app_context():
        token = create_access_token(identity="2")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def employee_headers(client):
    with client.application.app_context():
        token = create_access_token(identity="3")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def valid_playbook():
    return {
        "playbook_name": "Malware Response Plan",
        "description": "Steps to investigate and contain malware.",
        "incident_category": "Malware infection",
        "severity": "High"
    }


@pytest.fixture
def created_playbook(client, admin_headers, valid_playbook):
    response = client.post(
        f"{PREFIX}/playbooks",
        json=valid_playbook,
        headers=admin_headers
    )
    assert response.status_code == 201
    return response.get_json()["playbook"]["playbook_id"]


def test_create_without_token(client, valid_playbook):
    response = client.post(
        f"{PREFIX}/playbooks",
        json=valid_playbook
    )
    assert response.status_code == 401


def test_employee_cannot_create(
    client, employee_headers, valid_playbook
):
    response = client.post(
        f"{PREFIX}/playbooks",
        json=valid_playbook,
        headers=employee_headers
    )
    assert response.status_code == 403


def test_create_missing_name(
    client, admin_headers, valid_playbook
):
    data = valid_playbook.copy()
    del data["playbook_name"]

    response = client.post(
        f"{PREFIX}/playbooks",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_invalid_category(
    client, admin_headers, valid_playbook
):
    data = valid_playbook.copy()
    data["incident_category"] = "Unknown category"

    response = client.post(
        f"{PREFIX}/playbooks",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_invalid_severity(
    client, admin_headers, valid_playbook
):
    data = valid_playbook.copy()
    data["severity"] = "Extreme"

    response = client.post(
        f"{PREFIX}/playbooks",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_playbook_success(
    client, admin_headers, valid_playbook
):
    response = client.post(
        f"{PREFIX}/playbooks",
        json=valid_playbook,
        headers=admin_headers
    )

    assert response.status_code == 201

    data = response.get_json()
    assert data["message"] == "Playbook created successfully"
    assert data["playbook"]["playbook_name"] == "Malware Response Plan"
    assert data["playbook"]["response_actions"] == []


def test_get_all_playbooks(
    client, admin_headers, created_playbook
):
    response = client.get(
        f"{PREFIX}/playbooks",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert len(response.get_json()["playbooks"]) == 1


def test_analyst_can_view_playbooks(
    client, analyst_headers, created_playbook
):
    response = client.get(
        f"{PREFIX}/playbooks",
        headers=analyst_headers
    )

    assert response.status_code == 200
    assert len(response.get_json()["playbooks"]) == 1


def test_get_playbook_success(
    client, admin_headers, created_playbook
):
    response = client.get(
        f"{PREFIX}/playbooks/{created_playbook}",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.get_json()["playbook"]["playbook_id"] == created_playbook


def test_get_nonexistent_playbook(client, admin_headers):
    response = client.get(
        f"{PREFIX}/playbooks/99999",
        headers=admin_headers
    )

    assert response.status_code == 404

@pytest.fixture
def valid_action():
    return {
        "action_description": "Isolate the affected system",
        "step_number": 1,
        "assigned_user_id": 2
    }


@pytest.fixture
def created_action(
    client, admin_headers, created_playbook, valid_action
):
    response = client.post(
        f"{PREFIX}/playbooks/{created_playbook}/actions",
        json=valid_action,
        headers=admin_headers
    )
    assert response.status_code == 201

    actions = response.get_json()["playbook"]["response_actions"]
    return actions[0]["action_id"]


def test_employee_cannot_add_action(
    client, employee_headers, created_playbook, valid_action
):
    response = client.post(
        f"{PREFIX}/playbooks/{created_playbook}/actions",
        json=valid_action,
        headers=employee_headers
    )
    assert response.status_code == 403


def test_add_action_missing_description(
    client, admin_headers, created_playbook, valid_action
):
    data = valid_action.copy()
    del data["action_description"]

    response = client.post(
        f"{PREFIX}/playbooks/{created_playbook}/actions",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_add_action_invalid_step(
    client, admin_headers, created_playbook, valid_action
):
    data = valid_action.copy()
    data["step_number"] = 0

    response = client.post(
        f"{PREFIX}/playbooks/{created_playbook}/actions",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_add_action_success(
    client, admin_headers, created_playbook, valid_action
):
    response = client.post(
        f"{PREFIX}/playbooks/{created_playbook}/actions",
        json=valid_action,
        headers=admin_headers
    )

    assert response.status_code == 201

    actions = response.get_json()["playbook"]["response_actions"]
    assert len(actions) == 1
    assert actions[0]["status"] == "Pending"
    assert actions[0]["step_number"] == 1


def test_duplicate_step_rejected(
    client, admin_headers, created_playbook,
    created_action, valid_action
):
    response = client.post(
        f"{PREFIX}/playbooks/{created_playbook}/actions",
        json=valid_action,
        headers=admin_headers
    )
    assert response.status_code == 409


def test_add_action_nonexistent_playbook(
    client, admin_headers, valid_action
):
    response = client.post(
        f"{PREFIX}/playbooks/99999/actions",
        json=valid_action,
        headers=admin_headers
    )
    assert response.status_code == 404


def test_update_action_invalid_transition(
    client, admin_headers, created_action
):
    response = client.put(
        f"{PREFIX}/actions/{created_action}/status",
        json={"status": "Completed"},
        headers=admin_headers
    )
    assert response.status_code == 400


def test_update_action_to_in_progress(
    client, analyst_headers, created_action
):
    response = client.put(
        f"{PREFIX}/actions/{created_action}/status",
        json={"status": "In Progress"},
        headers=analyst_headers
    )

    assert response.status_code == 200
    assert response.get_json()["action"]["status"] == "In Progress"


def test_complete_action_success(
    client, admin_headers, created_action
):
    url = f"{PREFIX}/actions/{created_action}/status"

    first = client.put(
        url,
        json={"status": "In Progress"},
        headers=admin_headers
    )

    second = client.put(
        url,
        json={"status": "Completed"},
        headers=admin_headers
    )

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.get_json()["action"]["status"] == "Completed"
    assert second.get_json()["action"]["completion_date"] is not None


def test_actions_must_execute_in_order(
    client, admin_headers, created_playbook, created_action
):
    response = client.post(
        f"{PREFIX}/playbooks/{created_playbook}/actions",
        json={
            "action_description": "Restore affected services",
            "step_number": 2,
            "assigned_user_id": 2
        },
        headers=admin_headers
    )
    assert response.status_code == 201

    second_action_id = (
        response.get_json()["playbook"]["response_actions"][1]["action_id"]
    )

    response = client.put(
        f"{PREFIX}/actions/{second_action_id}/status",
        json={"status": "In Progress"},
        headers=admin_headers
    )
    assert response.status_code == 400
    assert "previous step" in response.get_json()["message"]


def test_employee_cannot_update_action(
    client, employee_headers, created_action
):
    response = client.put(
        f"{PREFIX}/actions/{created_action}/status",
        json={"status": "In Progress"},
        headers=employee_headers
    )
    assert response.status_code == 403


def test_delete_playbook_success(
    client, admin_headers, created_playbook
):
    url = f"{PREFIX}/playbooks/{created_playbook}"

    response = client.delete(url, headers=admin_headers)
    assert response.status_code == 200

    get_response = client.get(url, headers=admin_headers)
    assert get_response.status_code == 404


def test_employee_cannot_delete_playbook(
    client, employee_headers, created_playbook
):
    response = client.delete(
        f"{PREFIX}/playbooks/{created_playbook}",
        headers=employee_headers
    )
    assert response.status_code == 403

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
