import pytest
import sqlite3
import requests
import database

VULN_URL = "/Hanaa-Ballout/vulnerabilities"


@pytest.fixture
def created_vulnerability(
    client, auth_headers, valid_vulnerability, mock_assets_api
):
    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 201
    return response.get_json()["vulnerability"]["vulnerability_id"]


# 1. Service availability
def test_service_home(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "running" in response.get_json()["message"]


# 2. Successful vulnerability creation
def test_create_vulnerability(
    client, auth_headers, valid_vulnerability, mock_assets_api
):
    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 201
    assert response.get_json()["vulnerability"]["status"] == "Open"
    mock_assets_api.assert_called_once()


# 3. Missing required field
def test_missing_required_field(
    client, auth_headers, valid_vulnerability
):
    del valid_vulnerability["title"]

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 4. Invalid CVE identifier
def test_invalid_cve(client, auth_headers, valid_vulnerability):
    valid_vulnerability["cve_id"] = "INVALID-CVE"

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 5-6. CVSS scores outside valid boundaries
@pytest.mark.parametrize("score", [-0.1, 10.1])
def test_invalid_cvss(
    client, auth_headers, valid_vulnerability, score
):
    valid_vulnerability["cvss_score"] = score

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 7-8. Valid CVSS boundary conditions
@pytest.mark.parametrize("score", [0, 10])
def test_valid_cvss_boundary(
    client, auth_headers, valid_vulnerability,
    mock_assets_api, score
):
    valid_vulnerability["cvss_score"] = score

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 201
    assert response.get_json()["vulnerability"]["cvss_score"] == score


# 9. Invalid severity level
def test_invalid_severity(
    client, auth_headers, valid_vulnerability
):
    valid_vulnerability["severity_level"] = "Extreme"

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 10. Invalid asset ID
def test_invalid_asset_id(
    client, auth_headers, valid_vulnerability
):
    valid_vulnerability["asset_id"] = 0

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 11. Missing affected asset
def test_missing_affected_asset(
    client, auth_headers, valid_vulnerability, mock_assets_api
):
    mock_assets_api.return_value.status_code = 404

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 404
    assert response.get_json()["message"] == "Affected asset not found"


# 12. Assets service unavailable
def test_assets_service_unavailable(
    client, auth_headers, valid_vulnerability, mock_assets_api
):
    mock_assets_api.side_effect = requests.ConnectionError(
        "Simulated connection failure"
    )

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 503


# 13. Unexpected dependency response
def test_assets_service_error(
    client, auth_headers, valid_vulnerability, mock_assets_api
):
    mock_assets_api.return_value.status_code = 500

    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(1)
    )

    assert response.status_code == 502


# 14. Missing authentication token
def test_create_without_token(client, valid_vulnerability):
    response = client.post(
        VULN_URL,
        json=valid_vulnerability
    )

    assert response.status_code == 401


# 15. Unauthorized employee
def test_employee_cannot_create(
    client, auth_headers, valid_vulnerability
):
    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(4)
    )

    assert response.status_code == 403


# 16. Inactive administrator
def test_inactive_admin(
    client, auth_headers, valid_vulnerability
):
    response = client.post(
        VULN_URL,
        json=valid_vulnerability,
        headers=auth_headers(5)
    )

    assert response.status_code == 403


# 17. Retrieve existing vulnerability
def test_get_vulnerability(
    client, auth_headers, created_vulnerability
):
    response = client.get(
        f"{VULN_URL}/{created_vulnerability}",
        headers=auth_headers(1)
    )

    assert response.status_code == 200
    assert (
        response.get_json()["vulnerability"]["vulnerability_id"]
        == created_vulnerability
    )


# 18. Retrieve nonexistent vulnerability
def test_get_missing_vulnerability(client, auth_headers):
    response = client.get(
        f"{VULN_URL}/999",
        headers=auth_headers(1)
    )

    assert response.status_code == 404


# 19. Auditor can list vulnerabilities
def test_auditor_list_vulnerabilities(
    client, auth_headers, created_vulnerability
):
    response = client.get(
        VULN_URL,
        headers=auth_headers(3)
    )

    assert response.status_code == 200
    assert response.get_json()["count"] == 1


# 20. Analyst can update vulnerability
def test_analyst_update(
    client, auth_headers, created_vulnerability
):
    response = client.put(
        f"{VULN_URL}/{created_vulnerability}",
        json={"severity_level": "Critical"},
        headers=auth_headers(2)
    )

    assert response.status_code == 200
    assert (
        response.get_json()["vulnerability"]["severity_level"]
        == "Critical"
    )


# 21. Valid status transition
def test_valid_status_transition(
    client, auth_headers, created_vulnerability
):
    response = client.put(
        f"{VULN_URL}/{created_vulnerability}",
        json={"status": "Under Investigation"},
        headers=auth_headers(1)
    )

    assert response.status_code == 200
    assert (
        response.get_json()["vulnerability"]["status"]
        == "Under Investigation"
    )


# 22. Invalid status transition
def test_invalid_status_transition(
    client, auth_headers, created_vulnerability
):
    response = client.put(
        f"{VULN_URL}/{created_vulnerability}",
        json={"status": "Closed"},
        headers=auth_headers(1)
    )

    assert response.status_code == 400
    assert response.get_json()["message"] == "Invalid status transition"


# 23. Complete vulnerability lifecycle
def test_complete_lifecycle(
    client, auth_headers, created_vulnerability
):
    statuses = [
        "Under Investigation",
        "In Progress",
        "Resolved",
        "Closed"
    ]

    for status in statuses:
        response = client.put(
            f"{VULN_URL}/{created_vulnerability}",
            json={"status": status},
            headers=auth_headers(1)
        )

        assert response.status_code == 200

        vulnerability = response.get_json()["vulnerability"]

        assert vulnerability["status"] == status

        if status == "Resolved":
            assert vulnerability["resolution_date"] is not None


# 24. Invalid update field
def test_invalid_update_field(
    client, auth_headers, created_vulnerability
):
    response = client.put(
        f"{VULN_URL}/{created_vulnerability}",
        json={"unknown_field": "value"},
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 25. Successful vulnerability search
def test_search_vulnerabilities(
    client, auth_headers, created_vulnerability
):
    response = client.get(
        f"{VULN_URL}/search",
        query_string={"severity_level": "High"},
        headers=auth_headers(1)
    )

    assert response.status_code == 200
    assert response.get_json()["count"] == 1


# 26. Search without parameters
def test_search_missing_parameters(client, auth_headers):
    response = client.get(
        f"{VULN_URL}/search",
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 27. Invalid search parameter
def test_invalid_search_parameter(client, auth_headers):
    response = client.get(
        f"{VULN_URL}/search",
        query_string={"unknown": "value"},
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 28. Successful vulnerability deletion
def test_delete_vulnerability(
    client, auth_headers, created_vulnerability
):
    response = client.delete(
        f"{VULN_URL}/{created_vulnerability}",
        headers=auth_headers(1)
    )

    assert response.status_code == 200

    response = client.get(
        f"{VULN_URL}/{created_vulnerability}",
        headers=auth_headers(1)
    )

    assert response.status_code == 404


# 29. Analyst cannot delete vulnerabilities
def test_analyst_cannot_delete(
    client, auth_headers, created_vulnerability
):
    response = client.delete(
        f"{VULN_URL}/{created_vulnerability}",
        headers=auth_headers(2)
    )

    assert response.status_code == 403


# 30. Database constraint exception
def test_database_invalid_cvss(client):
    connection = database.get_db_connection()

    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("""
                INSERT INTO vulnerabilities (
                    title, description, cve_id, cvss_score,
                    severity_level, asset_id, discovery_source
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                "Test Vulnerability",
                "Test Description",
                "CVE-2026-1234",
                11,
                "High",
                1,
                "Security Scan"
            ))
    finally:
        connection.close()