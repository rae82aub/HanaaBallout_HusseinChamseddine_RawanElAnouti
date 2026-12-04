import pytest
import database
import importlib


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_users.db"

    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-secret-key-for-pytest-123456")

    users_app = importlib.import_module("app")

    users_app.app.config.update(
        TESTING=True,
        JWT_SECRET_KEY="test-only-secret-key-for-pytest-123456"
    )

    database.create_tables()

    with users_app.app.test_client() as client:
        yield client


@pytest.fixture
def valid_user():
    return {
        "full_name": "Test User",
        "username": "testuser",
        "email": "testuser@example.com",
        "password": "Password123",
        "department": "IT",
        "role": "Regular Employee"
    }
#resets the rate limiting counters before and after each testt
@pytest.fixture(autouse=True)
def reset_rate_limiter(client):
    from app import limiter

    limiter.reset()
    yield
    limiter.reset()