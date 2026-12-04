
import pytest
from flask_jwt_extended import create_access_token

PREFIX = "/Rawan-El-Anouti"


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
def valid_notification():
    return {
        "user_id": 2,
        "title": "Security Alert",
        "message": "Suspicious login activity detected.",
        "notification_type": "Security Alert",
        "severity": "High"
    }


def test_create_without_token(client, valid_notification):
    response = client.post(
        f"{PREFIX}/notifications",
        json=valid_notification
    )
    assert response.status_code == 401


def test_employee_cannot_create(
    client, employee_headers, valid_notification
):
    response = client.post(
        f"{PREFIX}/notifications",
        json=valid_notification,
        headers=employee_headers
    )
    assert response.status_code == 403


def test_create_missing_title(
    client, admin_headers, valid_notification
):
    data = valid_notification.copy()
    del data["title"]

    response = client.post(
        f"{PREFIX}/notifications",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_invalid_type(
    client, admin_headers, valid_notification
):
    data = valid_notification.copy()
    data["notification_type"] = "Invalid Type"

    response = client.post(
        f"{PREFIX}/notifications",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_invalid_severity(
    client, admin_headers, valid_notification
):
    data = valid_notification.copy()
    data["severity"] = "Extreme"

    response = client.post(
        f"{PREFIX}/notifications",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 400


def test_create_nonexistent_user(
    client, admin_headers, valid_notification
):
    data = valid_notification.copy()
    data["user_id"] = 9999

    response = client.post(
        f"{PREFIX}/notifications",
        json=data,
        headers=admin_headers
    )
    assert response.status_code == 404


def test_create_notification_success(
    client, admin_headers, valid_notification
):
    response = client.post(
        f"{PREFIX}/notifications",
        json=valid_notification,
        headers=admin_headers
    )

    assert response.status_code == 201

    data = response.get_json()
    assert data["message"] == "Notification created successfully"
    assert data["notification"]["user_id"] == 2
    assert data["notification"]["status"] == "Unread"

@pytest.fixture
def analyst_headers(client):
    with client.application.app_context():
        token = create_access_token(identity="2")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def created_notification(
    client, admin_headers, valid_notification
):
    response = client.post(
        f"{PREFIX}/notifications",
        json=valid_notification,
        headers=admin_headers
    )
    assert response.status_code == 201
    return response.get_json()["notification"]["notification_id"]


def test_get_user_notifications(
    client, admin_headers, created_notification
):
    response = client.get(
        f"{PREFIX}/notifications/user/2",
        headers=admin_headers
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["count"] == 1
    assert len(data["notifications"]) == 1


def test_get_notification_success(
    client, admin_headers, created_notification
):
    response = client.get(
        f"{PREFIX}/notifications/{created_notification}",
        headers=admin_headers
    )
    assert response.status_code == 200
    assert (
        response.get_json()["notification"]["notification_id"]
        == created_notification
    )


def test_get_nonexistent_notification(client, admin_headers):
    response = client.get(
        f"{PREFIX}/notifications/99999",
        headers=admin_headers
    )
    assert response.status_code == 404


def test_search_notifications_success(
    client, admin_headers, created_notification
):
    response = client.get(
        f"{PREFIX}/notifications/search?severity=High&status=Unread",
        headers=admin_headers
    )
    assert response.status_code == 200
    assert response.get_json()["count"] == 1


def test_search_invalid_severity(client, admin_headers):
    response = client.get(
        f"{PREFIX}/notifications/search?severity=Extreme",
        headers=admin_headers
    )
    assert response.status_code == 400


def test_employee_cannot_search(client, employee_headers):
    response = client.get(
        f"{PREFIX}/notifications/search",
        headers=employee_headers
    )
    assert response.status_code == 403


def test_analyst_search_own_notifications(
    client, analyst_headers, created_notification
):
    response = client.get(
        f"{PREFIX}/notifications/search",
        headers=analyst_headers
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["count"] == 1
    assert data["notifications"][0]["user_id"] == 2


def test_mark_notification_read(
    client, analyst_headers, created_notification
):
    response = client.put(
        f"{PREFIX}/notifications/{created_notification}/read",
        headers=analyst_headers
    )
    assert response.status_code == 200
    assert response.get_json()["notification"]["status"] == "Read"


def test_mark_notification_read_twice(
    client, admin_headers, created_notification
):
    url = f"{PREFIX}/notifications/{created_notification}/read"

    first = client.put(url, headers=admin_headers)
    second = client.put(url, headers=admin_headers)

    assert first.status_code == 200
    assert second.status_code == 200
    assert (
        second.get_json()["message"]
        == "Notification is already marked as read"
    )


def test_employee_cannot_read_other_notification(
    client, employee_headers, created_notification
):
    response = client.put(
        f"{PREFIX}/notifications/{created_notification}/read",
        headers=employee_headers
    )
    assert response.status_code == 403


def test_admin_delete_notification(
    client, admin_headers, created_notification
):
    url = f"{PREFIX}/notifications/{created_notification}"

    response = client.delete(url, headers=admin_headers)
    assert response.status_code == 200

    get_response = client.get(url, headers=admin_headers)
    assert get_response.status_code == 404


def test_employee_cannot_delete_notification(
    client, employee_headers, created_notification
):
    response = client.delete(
        f"{PREFIX}/notifications/{created_notification}",
        headers=employee_headers
    )
    assert response.status_code == 403

def test_pagination_success(
    client, admin_headers, valid_notification
):
    for i in range(5):
        notification = valid_notification.copy()
        notification["title"] = f"Security Alert {i}"

        response = client.post(
            f"{PREFIX}/notifications",
            json=notification,
            headers=admin_headers
        )
        assert response.status_code == 201

    response = client.get(
        f"{PREFIX}/notifications/user/2?page=1&limit=2",
        headers=admin_headers
    )

    assert response.status_code == 200
    data = response.get_json()

    assert len(data["notifications"]) == 2
    assert data["count"] == 2
    assert data["pagination"]["total"] == 5
    assert data["pagination"]["total_pages"] == 3


def test_pagination_second_page(
    client, admin_headers, valid_notification
):
    for i in range(3):
        notification = valid_notification.copy()
        notification["title"] = f"Notification {i}"

        response = client.post(
            f"{PREFIX}/notifications",
            json=notification,
            headers=admin_headers
        )
        assert response.status_code == 201

    response = client.get(
        f"{PREFIX}/notifications/user/2?page=2&limit=2",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert len(response.get_json()["notifications"]) == 1


def test_pagination_invalid_page(client, admin_headers):
    response = client.get(
        f"{PREFIX}/notifications/user/2?page=0&limit=10",
        headers=admin_headers
    )

    assert response.status_code == 400


def test_pagination_invalid_limit(client, admin_headers):
    response = client.get(
        f"{PREFIX}/notifications/user/2?page=1&limit=200",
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
