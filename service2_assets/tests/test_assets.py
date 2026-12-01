import pytest
import sqlite3
import database

ASSETS_URL = "/Hanaa-Ballout/assets"


@pytest.fixture
def created_asset(client, auth_headers, valid_asset):
    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 201
    return response.get_json()["asset_id"]


# 1. Service availability
def test_service_home(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "running" in response.get_json()["message"]


# 2. Successful asset creation
def test_create_asset(client, auth_headers, valid_asset):
    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 201
    assert "asset_id" in response.get_json()


# 3. Missing required field
def test_create_missing_field(client, auth_headers, valid_asset):
    del valid_asset["asset_name"]

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 4. Invalid asset type
def test_invalid_asset_type(client, auth_headers, valid_asset):
    valid_asset["asset_type"] = "Invalid Type"

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 5. Invalid IP address
def test_invalid_ip_address(client, auth_headers, valid_asset):
    valid_asset["ip_address"] = "999.999.999.999"

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 6. Invalid criticality level
def test_invalid_criticality(client, auth_headers, valid_asset):
    valid_asset["criticality_level"] = "Extreme"

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 7. Invalid asset status
def test_invalid_status(client, auth_headers, valid_asset):
    valid_asset["status"] = "Unknown"

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 8. Invalid owner ID boundary
def test_zero_owner_id(client, auth_headers, valid_asset):
    valid_asset["owner_id"] = 0

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 9. Valid owner ID boundary
def test_minimum_owner_id(client, auth_headers, valid_asset):
    valid_asset["owner_id"] = 1

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 201


# 10. Nonexistent asset owner
def test_missing_owner(client, auth_headers, valid_asset):
    valid_asset["owner_id"] = 999

    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(1)
    )

    assert response.status_code == 404


# 11. Missing authentication token
def test_create_without_token(client, valid_asset):
    response = client.post(ASSETS_URL, json=valid_asset)

    assert response.status_code == 401


# 12. Unauthorized employee
def test_employee_cannot_create(client, auth_headers, valid_asset):
    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(4)
    )

    assert response.status_code == 403


# 13. Inactive administrator
def test_inactive_admin(client, auth_headers, valid_asset):
    response = client.post(
        ASSETS_URL,
        json=valid_asset,
        headers=auth_headers(5)
    )

    assert response.status_code == 403


# 14. Retrieve an existing asset
def test_get_asset(client, auth_headers, created_asset):
    response = client.get(
        f"{ASSETS_URL}/{created_asset}",
        headers=auth_headers(1)
    )

    assert response.status_code == 200
    assert response.get_json()["asset"]["asset_id"] == created_asset


# 15. Retrieve a nonexistent asset
def test_get_missing_asset(client, auth_headers):
    response = client.get(
        f"{ASSETS_URL}/999",
        headers=auth_headers(1)
    )

    assert response.status_code == 404


# 16. Successful asset update
def test_update_asset(client, auth_headers, created_asset):
    response = client.put(
        f"{ASSETS_URL}/{created_asset}",
        json={"criticality_level": "Critical"},
        headers=auth_headers(1)
    )

    assert response.status_code == 200
    assert response.get_json()["asset"]["criticality_level"] == "Critical"


# 17. Invalid update field
def test_invalid_update_field(client, auth_headers, created_asset):
    response = client.put(
        f"{ASSETS_URL}/{created_asset}",
        json={"invalid_field": "value"},
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 18. Successful asset deletion
def test_delete_asset(client, auth_headers, created_asset):
    response = client.delete(
        f"{ASSETS_URL}/{created_asset}",
        headers=auth_headers(1)
    )

    assert response.status_code == 200

    response = client.get(
        f"{ASSETS_URL}/{created_asset}",
        headers=auth_headers(1)
    )

    assert response.status_code == 404


# 19. Auditor can list assets
def test_auditor_list_assets(client, auth_headers, created_asset):
    response = client.get(
        ASSETS_URL,
        headers=auth_headers(3)
    )

    assert response.status_code == 200
    assert response.get_json()["count"] == 1


# 20. Analyst can retrieve an asset
def test_analyst_get_asset(client, auth_headers, created_asset):
    response = client.get(
        f"{ASSETS_URL}/{created_asset}",
        headers=auth_headers(2)
    )

    assert response.status_code == 200


# 21. Successful asset search
def test_search_assets(client, auth_headers, created_asset):
    response = client.get(
        f"{ASSETS_URL}/search",
        query_string={"asset_name": "Test"},
        headers=auth_headers(1)
    )

    assert response.status_code == 200
    assert response.get_json()["count"] == 1


# 22. Search without parameters
def test_search_missing_parameters(client, auth_headers):
    response = client.get(
        f"{ASSETS_URL}/search",
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 23. Invalid search parameter
def test_invalid_search_parameter(client, auth_headers):
    response = client.get(
        f"{ASSETS_URL}/search",
        query_string={"unknown": "value"},
        headers=auth_headers(1)
    )

    assert response.status_code == 400


# 24. Database constraint exception
def test_database_invalid_criticality(client):
    connection = database.get_db_connection()

    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("""
                INSERT INTO assets
                (asset_name, asset_type, ip_address,
                 owner_id, department, criticality_level)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                "Test Asset",
                "Server",
                "192.168.1.10",
                1,
                "IT",
                "Invalid Level"
            ))
    finally:
        connection.close()