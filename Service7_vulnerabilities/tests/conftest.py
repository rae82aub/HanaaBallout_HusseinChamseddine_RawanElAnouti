import pytest
import sqlite3
import database
import importlib
from unittest.mock import Mock
from flask_jwt_extended import create_access_token


@pytest.fixture
def client(tmp_path, monkeypatch):
    vulnerabilities_db = tmp_path / "test_vulnerabilities.db"
    users_db = tmp_path / "test_users.db"

    monkeypatch.setattr(
        database, "DATABASE", str(vulnerabilities_db)
    )

    monkeypatch.setenv(
        "JWT_SECRET_KEY",
        "test-only-secret-key-for-pytest-123456"
    )

    vulnerabilities_app = importlib.import_module("app")

    monkeypatch.setattr(
        vulnerabilities_app, "USERS_DB", users_db
    )

    monkeypatch.setitem(
        vulnerabilities_app.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        vulnerabilities_app.app.config,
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

    with vulnerabilities_app.app.test_client() as client:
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
def mock_assets_api(client, monkeypatch):
    vulnerabilities_app = importlib.import_module("app")

    mock_get = Mock()
    mock_get.return_value.status_code = 200

    monkeypatch.setattr(
        vulnerabilities_app.requests, "get", mock_get
    )

    return mock_get


@pytest.fixture
def valid_vulnerability():
    return {
        "title": "Test Vulnerability",
        "description": "Test vulnerability description",
        "cve_id": "CVE-2026-1234",
        "cvss_score": 7.5,
        "severity_level": "High",
        "asset_id": 1,
        "discovery_source": "Security Scan"
    }