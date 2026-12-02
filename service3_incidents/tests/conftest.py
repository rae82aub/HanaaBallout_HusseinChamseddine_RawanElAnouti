import sys
import sqlite3
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SERVICE_DIR = PROJECT_ROOT / "service3_incidents"

sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(SERVICE_DIR))


@pytest.fixture
def test_databases(tmp_path, monkeypatch):
    import database as incident_db
    import common

    incidents_path = tmp_path / "incidents_test.db"
    users_path = tmp_path / "users_test.db"
    logs_path = tmp_path / "logs_test.db"

    monkeypatch.setattr(incident_db, "DB_PATH", incidents_path)
    monkeypatch.setattr(incident_db, "USERS_DB_PATH", users_path)
    monkeypatch.setattr(common, "DEFAULT_USERS_DB", users_path)
    monkeypatch.setattr(common, "LOGS_DB", logs_path)

    incident_db.create_tables()

    connection = sqlite3.connect(users_path)
    connection.execute("""
        CREATE TABLE users (
            user_id INTEGER PRIMARY KEY,
            full_name TEXT,
            username TEXT,
            email TEXT,
            password_hash TEXT,
            department TEXT,
            role TEXT,
            account_status TEXT
        )
    """)
    connection.executemany("""
        INSERT INTO users
        (user_id, username, role, account_status)
        VALUES (?, ?, ?, ?)
    """, [
        (1, "admin", "Security Administrator", "Active"),
        (2, "analyst", "Security Analyst", "Active"),
        (3, "employee", "Regular Employee", "Active")
    ])
    connection.commit()
    connection.close()

    return {
        "incidents": incidents_path,
        "users": users_path,
        "logs": logs_path
    }


@pytest.fixture
def client(test_databases, monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "sprint2-isolated-jwt-test-secret-key-2026")

    import app as incident_app

    incident_app.app.config.update(
        TESTING=True,
        JWT_SECRET_KEY="sprint2-isolated-jwt-test-secret-key-2026"
    )

    return incident_app.app.test_client()
