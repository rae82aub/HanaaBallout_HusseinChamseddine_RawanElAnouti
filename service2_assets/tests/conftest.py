import pytest
import sqlite3
import database
import importlib
from flask_jwt_extended import create_access_token


@pytest.fixture
def client(tmp_path, monkeypatch):
    assets_db = tmp_path / "test_assets.db"
    users_db = tmp_path / "test_users.db"

    monkeypatch.setattr(database, "DATABASE", str(assets_db))
    monkeypatch.setenv(
        "JWT_SECRET_KEY",
        "test-only-secret-key-for-pytest-123456"
    )

    assets_app = importlib.import_module("app")

    monkeypatch.setattr(assets_app, "USERS_DB", users_db)

    monkeypatch.setitem(assets_app.app.config, "TESTING", True)
    monkeypatch.setitem(
        assets_app.app.config,
        "JWT_SECRET_KEY",
        "test-only-secret-key-for-pytest-123456"
    )

    database.init_db()

    with sqlite3.connect(users_db) as conn:
        conn.execute("""
            CREATE TABLE users (
                user_id INTEGER PRIMARY KEY,
                role TEXT NOT NULL,
                account_status TEXT NOT NULL
            )
        """)

        conn.executemany(
            "INSERT INTO users VALUES (?, ?, ?)",
            [
                (1, "Security Administrator", "Active"),
                (2, "Security Analyst", "Active"),
                (3, "Auditor", "Active"),
                (4, "Regular Employee", "Active"),
                (5, "Security Administrator", "Inactive")
            ]
        )

    with assets_app.app.test_client() as client:
        yield client


@pytest.fixture
def auth_headers(client):
    def generate_headers(user_id):
        with client.application.app_context():
            token = create_access_token(
                identity=str(user_id)
            )

        return {"Authorization": f"Bearer {token}"}

    return generate_headers


@pytest.fixture
def valid_asset():
    return {
        "asset_name": "Test Server",
        "asset_type": "Server",
        "ip_address": "192.168.1.10",
        "operating_system": "Linux",
        "owner_id": 1,
        "department": "IT",
        "location": "Data Center",
        "criticality_level": "High",
        "status": "Active"
    }