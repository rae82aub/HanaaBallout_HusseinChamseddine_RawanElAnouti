import logging
import os
import sys
from collections import Counter
from contextlib import closing
from math import isfinite
from pathlib import Path

import requests
from flask import Flask, g, request, jsonify
from flask_jwt_extended import JWTManager
from dotenv import load_dotenv

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_DIR))

from common import (
    ASSETS_DB,
    INCIDENTS_DB,
    LOGS_DB,
    PREFIX,
    THREATS_DB,
    VULNERABILITIES_DB,
    connect_sqlite,
    role_required,
    users_db_path,
)

from service_errors import DependencyUnavailable, register_error_handlers
from circuit import CircuitBreaker

load_dotenv(PROJECT_DIR / ".env")

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY")

if not app.config["JWT_SECRET_KEY"]:
    raise RuntimeError("JWT_SECRET_KEY is missing from .env")

jwt = JWTManager(app)
register_error_handlers(app, jwt)

SERVICE_NAME = "Security Reports"
app.config["REPORT_SQLITE_FALLBACK"] = os.environ.get("REPORT_SQLITE_FALLBACK", "1") == "1"
REPORT_ROLES = ["Security Administrator", "Auditor"]
OPEN_INCIDENT_STATUSES = ["Open", "Under Investigation", "Mitigated"]

USERS_API = os.environ.get(
    "USERS_API",
    "http://127.0.0.1:5000/Hanaa-Ballout/users"
)
ASSETS_API = os.environ.get(
    "ASSETS_API",
    "http://127.0.0.1:5001/Hanaa-Ballout/assets"
)
INCIDENTS_API = os.environ.get(
    "INCIDENTS_API",
    "http://127.0.0.1:5003/Rawan-El-Anouti/incidents"
)
VULNERABILITIES_API = os.environ.get(
    "VULNERABILITIES_API",
    "http://127.0.0.1:5002/Hanaa-Ballout/vulnerabilities"
)


app.config.update(
    REPORT_FAILURE_THRESHOLD=int(os.environ.get("REPORT_FAILURE_THRESHOLD", "3")),
    REPORT_RECOVERY_SECONDS=float(os.environ.get("REPORT_RECOVERY_SECONDS", "15")),
    REPORT_TIMEOUT_SECONDS=float(os.environ.get("REPORT_TIMEOUT_SECONDS", "5")),
)

if app.config["REPORT_FAILURE_THRESHOLD"] <= 0 or any(
    not isfinite(app.config[key]) or app.config[key] <= 0
    for key in ("REPORT_RECOVERY_SECONDS", "REPORT_TIMEOUT_SECONDS")
):
    raise ValueError("Report breaker thresholds and timeouts must be positive and finite")

app.logger.setLevel(logging.INFO)
BREAKERS = {
    url: CircuitBreaker(
        name, app.config["REPORT_FAILURE_THRESHOLD"], app.config["REPORT_RECOVERY_SECONDS"], app.logger,
    )
    for name, url in (
        ("users", USERS_API), ("assets", ASSETS_API), ("incidents", INCIDENTS_API),
        ("vulnerabilities", VULNERABILITIES_API),
    )
}


def auth_headers():
    return {"Authorization": request.headers.get("Authorization", "")}


def fetch_api_list(url, list_key=None):
    """Collect a validated list from an upstream service."""
    try:
        response = requests.get(url, headers=auth_headers(),
                                timeout=app.config["REPORT_TIMEOUT_SECONDS"])
        if response.status_code != 200:
            raise DependencyUnavailable(f"Upstream returned HTTP {response.status_code}")
        payload = response.json()
    except (requests.RequestException, ValueError) as error:
        raise DependencyUnavailable("Upstream request failed") from error
    if isinstance(payload, dict) and list_key:
        payload = payload.get(list_key)
    if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
        raise DependencyUnavailable("Upstream returned an invalid record list")
    return payload


def read_table(db_path, query):
    """Read a SQLite data source and distinguish a missing file from empty data."""
    if not Path(db_path).is_file():
        raise DependencyUnavailable("SQLite data source is missing")
    with closing(connect_sqlite(db_path)) as connection:
        return [dict(row) for row in connection.execute(query)]


def collect_with_fallback(url, list_key, db_path, query):
    try:
        return BREAKERS[url].call(fetch_api_list, url, list_key)
    except DependencyUnavailable:
        if not app.config["REPORT_SQLITE_FALLBACK"]:
            raise
        records = read_table(db_path, query)
        g.report_fallback = True
        return records


@app.after_request
def disclose_report_fallback(response):
    if g.get("report_fallback") and response.status_code == 200:
        response.headers["X-Report-Data-Source"] = "sqlite-fallback"
    return response


def collect_users():
    return collect_with_fallback(USERS_API, "users", users_db_path(), "SELECT user_id FROM users")


def collect_assets():
    return collect_with_fallback(ASSETS_API, "assets", ASSETS_DB, "SELECT * FROM assets")


def collect_incidents():
    return collect_with_fallback(INCIDENTS_API, "incidents", INCIDENTS_DB, "SELECT * FROM incidents")


def collect_vulnerabilities():
    return collect_with_fallback(
        VULNERABILITIES_API, "vulnerabilities", VULNERABILITIES_DB, "SELECT * FROM vulnerabilities"
    )


def collect_threats():
    return read_table(THREATS_DB, "SELECT * FROM threats ORDER BY threat_id")


def collect_log_actions():
    """Stream only the action field in insertion order for the activity report."""
    if not LOGS_DB.is_file():
        raise DependencyUnavailable("Audit log database is missing")
    with closing(connect_sqlite(LOGS_DB)) as connection:
        for row in connection.execute("SELECT action FROM logs ORDER BY log_id"):
            yield row[0]


def report_limit():
    raw = request.args.get("limit", "5")
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 3:
        return None
    value = int(raw)
    return value if 1 <= value <= 100 else None


def group_counts(records, field):
    counts = {}
    for record in records:
        key = record.get(field, "Unknown")
        counts[str(key)] = counts.get(str(key), 0) + 1
    return counts


@app.route("/", methods=["GET"])
def home():
    """Return a confirmation that the Security Reports Service is running."""
    return jsonify({
        "message": "Security Reports Service is running"
    })


@app.route(f"{PREFIX}/reports/summary", methods=["GET"])
@role_required(REPORT_ROLES, SERVICE_NAME)
def security_summary():
    """Return an overview of users, assets, open incidents, and critical threats."""
    users = collect_users()
    assets = collect_assets()
    incidents = collect_incidents()
    threats = collect_threats()

    open_incidents = [
        incident for incident in incidents
        if incident.get("status") in OPEN_INCIDENT_STATUSES
    ]
    critical_threats = [
        threat for threat in threats
        if threat.get("severity") == "Critical"
    ]

    return jsonify({
        "message": "Security summary generated successfully",
        "report": {
            "users": len(users),
            "assets": len(assets),
            "open_incidents": len(open_incidents),
            "critical_threats": len(critical_threats)
        }
    }), 200


@app.route(f"{PREFIX}/reports/incidents", methods=["GET"])
@role_required(REPORT_ROLES, SERVICE_NAME)
def incident_report():
    """Return incident totals grouped by severity and status."""
    incidents = collect_incidents()

    return jsonify({
        "message": "Incident report generated successfully",
        "report": {
            "total_incidents": len(incidents),
            "incidents_by_severity": group_counts(incidents, "severity"),
            "incidents_by_status": group_counts(incidents, "status")
        }
    }), 200


@app.route(f"{PREFIX}/reports/assets", methods=["GET"])
@role_required(REPORT_ROLES, SERVICE_NAME)
def asset_report():
    """Return asset totals, critical assets, and grouping by type."""
    assets = collect_assets()
    critical_assets = [
        asset for asset in assets
        if asset.get("criticality_level") == "Critical"
    ]

    return jsonify({
        "message": "Asset report generated successfully",
        "report": {
            "total_assets": len(assets),
            "critical_assets": len(critical_assets),
            "assets_by_type": group_counts(assets, "asset_type"),
            "assets_by_criticality": group_counts(assets, "criticality_level")
        }
    }), 200


@app.route(f"{PREFIX}/reports/threats", methods=["GET"])
@role_required(REPORT_ROLES, SERVICE_NAME)
def threat_report():
    """Return threat totals grouped by severity and type, plus recent threats."""
    limit = report_limit()
    if limit is None:
        return jsonify(message="limit must be an integer from 1 to 100"), 400
    threats = collect_threats()
    recent_threats = sorted(
        threats,
        key=lambda item: item.get("date_added") or "",
        reverse=True
    )[:limit]

    return jsonify({
        "message": "Threat report generated successfully",
        "report": {
            "total_threats": len(threats),
            "threats_by_severity": group_counts(threats, "severity"),
            "threats_by_type": group_counts(threats, "threat_type"),
            "recent_threats": recent_threats
        }
    }), 200


@app.route(f"{PREFIX}/reports/vulnerabilities", methods=["GET"])
@role_required(REPORT_ROLES, SERVICE_NAME)
def vulnerability_report():
    """Return vulnerability totals grouped by severity and status."""
    vulnerabilities = collect_vulnerabilities()
    critical_vulnerabilities = [
        item for item in vulnerabilities
        if item.get("severity_level") == "Critical"
    ]

    return jsonify({
        "message": "Vulnerability report generated successfully",
        "report": {
            "total_vulnerabilities": len(vulnerabilities),
            "vulnerabilities_by_severity": group_counts(
                vulnerabilities, "severity_level"
            ),
            "vulnerabilities_by_status": group_counts(vulnerabilities, "status"),
            "critical_vulnerabilities": len(critical_vulnerabilities)
        }
    }), 200


@app.route(f"{PREFIX}/reports/activity", methods=["GET"])
@role_required(REPORT_ROLES, SERVICE_NAME)
def activity_report():
    """Return security activity statistics generated from audit logs."""
    limit = report_limit()
    if limit is None:
        return jsonify(message="limit must be an integer from 1 to 100"), 400
    action_counts = Counter()
    total = login_attempts = failed_logins = 0
    for action in collect_log_actions():
        action_counts[action] += 1
        total += 1
        normalized = action.lower()
        if "login" in normalized:
            login_attempts += 1
            if "fail" in normalized:
                failed_logins += 1

    most_performed = [
        {"action": action, "count": count}
        for action, count in action_counts.most_common(limit)
    ]

    return jsonify({
        "message": "Activity report generated successfully",
        "report": {
            "total_user_activities": total,
            "login_attempts": login_attempts,
            "failed_login_attempts": failed_logins,
            "most_performed_actions": most_performed
        }
    }), 200


if __name__ == "__main__":
    app.run(debug=True, port=5006)
