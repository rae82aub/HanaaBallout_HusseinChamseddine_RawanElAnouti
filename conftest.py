"""Isolated service imports and authenticated clients for Sprint II tests."""

import importlib.util
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask_jwt_extended import create_access_token

import common

ROOT = Path(__file__).resolve().parent
ROLES = ("Security Administrator", "Security Analyst", "Employee", "Auditor")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    paths = {name: tmp_path / f"{name}.db" for name in ("users", "threats", "logs")}
    monkeypatch.setenv("JWT_SECRET_KEY", "pytest-only-signing-key-for-synthetic-data")
    monkeypatch.setenv("USERS_DB_PATH", str(paths["users"]))
    monkeypatch.setenv("AUDIT_DB_PATH", str(paths["logs"]))
    monkeypatch.setenv("THREATS_DB_PATH", str(paths["threats"]))
    monkeypatch.setattr(common, "LOGS_DB", paths["logs"])
    monkeypatch.setattr(common, "THREATS_DB", paths["threats"])
    with closing(sqlite3.connect(paths["users"])) as connection, connection:
        connection.execute(
            "CREATE TABLE users (user_id INTEGER PRIMARY KEY, username TEXT, "
            "role TEXT, account_status TEXT)"
        )
        connection.executemany(
            "INSERT INTO users VALUES (?, ?, ?, 'Active')",
            [(number, f"fixture_{number}", role) for number, role in enumerate(ROLES, 1)],
        )

    def load(service):
        directory = ROOT / service
        if (directory / "database.py").exists():
            database = load_module(f"{service}_database", directory / "database.py")
            database.DATABASE = str(paths["threats" if service.startswith("service4") else "logs"])
            monkeypatch.setitem(sys.modules, "database", database)
        monkeypatch.syspath_prepend(str(directory))
        module = load_module(f"{service}_app", directory / "app.py")
        module.app.config.update(TESTING=True)
        return module

    return SimpleNamespace(load=load, paths=paths)


@pytest.fixture
def auth():
    def headers(app, user=1, **kwargs):
        with app.app_context():
            token = create_access_token(identity=str(user), **kwargs)
        return {"Authorization": f"Bearer {token}"}

    return headers
