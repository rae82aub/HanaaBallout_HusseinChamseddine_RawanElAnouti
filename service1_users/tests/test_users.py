import pytest
import sqlite3
import database

REGISTER_URL = "/Hanaa-Ballout/users/register"
LOGIN_URL = "/Hanaa-Ballout/users/login"


# 1. Service availability
def test_service_home(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "running" in response.get_json()["message"]


# 2. Successful registration
def test_register_success(client, valid_user):
    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 201
    assert "user_id" in response.get_json()


# 3. Missing required field
def test_register_missing_field(client, valid_user):
    del valid_user["email"]

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 400


# 4. Invalid email
def test_register_invalid_email(client, valid_user):
    valid_user["email"] = "invalid-email"

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 400
    assert response.get_json()["message"] == "Invalid email format"


# 5. Password below minimum length
def test_password_too_short(client, valid_user):
    valid_user["password"] = "1234567"

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 400


# 6. Password boundary condition
def test_password_minimum_length(client, valid_user):
    valid_user["password"] = "12345678"

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 201


# 7. Invalid role
def test_register_invalid_role(client, valid_user):
    valid_user["role"] = "Invalid Role"

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 400


# 8. Unauthorized administrator registration
def test_register_admin_without_permission(client, valid_user):
    valid_user["role"] = "Security Administrator"

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 403


# 9. Duplicate username
def test_duplicate_username(client, valid_user):
    first = client.post(REGISTER_URL, json=valid_user)
    assert first.status_code == 201

    valid_user["email"] = "another@example.com"

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 409


# 10. Duplicate email
def test_duplicate_email(client, valid_user):
    first = client.post(REGISTER_URL, json=valid_user)
    assert first.status_code == 201

    valid_user["username"] = "anotheruser"

    response = client.post(REGISTER_URL, json=valid_user)

    assert response.status_code == 409


# 11. Successful login
def test_login_success(client, valid_user):
    registered = client.post(REGISTER_URL, json=valid_user)
    assert registered.status_code == 201

    response = client.post(LOGIN_URL, json={
        "username": valid_user["username"],
        "password": valid_user["password"]
    })

    assert response.status_code == 200
    assert "access_token" in response.get_json()


# 12. Incorrect password
def test_login_wrong_password(client, valid_user):
    registered = client.post(REGISTER_URL, json=valid_user)
    assert registered.status_code == 201

    response = client.post(LOGIN_URL, json={
        "username": valid_user["username"],
        "password": "WrongPassword"
    })

    assert response.status_code == 401


# 13. Missing login credentials
def test_login_missing_credentials(client):
    response = client.post(LOGIN_URL, json={})

    assert response.status_code == 400


# 14. Nonexistent user
def test_login_nonexistent_user(client):
    response = client.post(LOGIN_URL, json={
        "username": "nonexistent",
        "password": "Password123"
    })

    assert response.status_code == 401


# 15. Protected endpoint without token
def test_protected_endpoint_without_token(client):
    response = client.put(
        "/Hanaa-Ballout/users/1",
        json={"full_name": "Updated Name"}
    )

    assert response.status_code == 401


# 16. Database constraint exception
def test_database_invalid_role(client):
    connection = database.get_connection()

    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("""
                INSERT INTO users
                (full_name, username, email, password_hash,
                 department, role)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                "Test User",
                "invaliduser",
                "invalid@example.com",
                "test-hash",
                "IT",
                "Invalid Role"
            ))
    finally:
        connection.close()

USERS_URL = "/Hanaa-Ballout/users"


@pytest.fixture
def authenticated_user(client, valid_user):
    registration = client.post(REGISTER_URL, json=valid_user)
    assert registration.status_code == 201

    login = client.post(LOGIN_URL, json={
        "username": valid_user["username"],
        "password": valid_user["password"]
    })
    assert login.status_code == 200

    return {
        "user_id": registration.get_json()["user_id"],
        "headers": {
            "Authorization": "Bearer " + login.get_json()["access_token"]
        }
    }


# 17. Retrieve own account
def test_get_own_user(client, valid_user, authenticated_user):
    response = client.get(
        f"{USERS_URL}/{valid_user['username']}",
        headers=authenticated_user["headers"]
    )

    assert response.status_code == 200
    assert "password_hash" not in response.get_json()


# 18. Update own account
def test_update_own_user(client, authenticated_user):
    user_id = authenticated_user["user_id"]

    response = client.put(
        f"{USERS_URL}/{user_id}",
        json={"full_name": "Updated Name"},
        headers=authenticated_user["headers"]
    )

    assert response.status_code == 200


# 19. Missing user resource
def test_get_missing_user(client, authenticated_user):
    response = client.get(
        f"{USERS_URL}/nonexistent-user",
        headers=authenticated_user["headers"]
    )

    assert response.status_code == 404


# 20. Employee cannot list all users
def test_employee_cannot_list_users(client, authenticated_user):
    response = client.get(
        USERS_URL,
        headers=authenticated_user["headers"]
    )

    assert response.status_code == 403


# 21. Employee cannot delete users
def test_employee_cannot_delete_user(client, authenticated_user):
    user_id = authenticated_user["user_id"]

    response = client.delete(
        f"{USERS_URL}/{user_id}",
        headers=authenticated_user["headers"]
    )

    assert response.status_code == 403


# 22. Reject empty update field
def test_update_empty_name(client, authenticated_user):
    user_id = authenticated_user["user_id"]

    response = client.put(
        f"{USERS_URL}/{user_id}",
        json={"full_name": ""},
        headers=authenticated_user["headers"]
    )

    assert response.status_code == 400