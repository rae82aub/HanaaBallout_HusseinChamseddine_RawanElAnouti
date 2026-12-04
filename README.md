**EECE 435L Sprint II**

## Team and services

| # | Service | Owner | Directory | Container port |
|---|---|---|---|---|
| 1 | Users and Identity Management | Hanaa Ballout | `service1_users/` | 5000 |
| 2 | Asset Management | Hanaa Ballout | `service2_assets/` | 5001 |
| 3 | Incident Management | Rawan El Anouti | `service3_incidents/` | 5003 |
| 4 | Threat Intelligence | Hussein Chamseddine | `service4_threats/` | 5004 |
| 5 | Security Audit Logging | Hussein Chamseddine | `service5_logs/` | 5005 |
| 6 | Security Reports | Hussein Chamseddine | `service6_reports/` | 5006 |
| 7 | Vulnerability Management | Hanaa Ballout | `Service7_vulnerabilities/` | 5002 |
| 8 | Notification and Alert Management | Rawan El Anouti | `service8_notifications/` | 5008 |
| 9 | Security Playbooks and Response Automation | Rawan El Anouti | `service9_playbooks/` | 5009 |

### Key features

- **Users:** account registration, authentication, JWT generation, role-based permissions, user management, and rate limiting.
- **Assets:** registration, assignment, criticality/status tracking, search, and maintenance of IT assets.
- **Incidents:** reporting, assignment, status transitions, investigation notes, and notifications to assignees.
- **Threats:** management and validation of indicators such as IPs/domains/hashes; per-user rate limiting.
- **Audit logs:** searchable security activity and indexed log retrieval.
- **Reports:** security summaries and cross-service reports; circuit breaker and configurable fallback behavior.
- **Vulnerabilities:** registration, search, tracking, and asset association.
- **Notifications:** creation, retrieval, read/unread state, role-aware access, and paginated queries.
- **Playbooks:** ordered response actions, state transitions, and optimized indexed retrieval.

## Sprint II deliverables

| Requirement | Implementation / evidence |
|---|---|
| **1. Automated builds** | PyBuilder and Makefile configurations in the service directories; reproducible clean/build/package commands |
| **2. Automated testing** | Pytest suites across all nine services, including permissions, validation, and error paths |
| **3. Containerization** | Service Dockerfiles, shared Compose deployment, service networking, and persistent SQLite volumes |
| **4. Profiling and optimization** | CPU/line/memory profiling; pagination and database indexing; benchmark scripts and retained outputs |
| **5. HTTP error handling** | Appropriate 400, 401, 403, 404, 500, and 503 paths, plus service-specific codes such as 409 and 429 |
| **6. Professional enhancements** | Rate limiting (Service 1/4), audit indexes (Service 5), circuit breaker (Service 6), secure configuration, health/readiness checks (Services 3/8/9), and response-action indexing (Service 9) |

### Latest verified integration results — December 4, 2026

All **209 automated tests passed across all nine service suites** after resolving the Service 1 test fixture ordering issue.

| Service | Tests passed |
|---|---:|
| Users (1) | 22 |
| Assets (2) | 24 |
| Incidents (3) | 28 |
| Threats (4) | 18 |
| Audit Logs (5) | 19 |
| Reports (6) | 14 |
| Vulnerabilities (7) | 30 |
| Notifications (8) | 27 |
| Playbooks (9) | 27 |
| **Total** | **209** |

The merged `compose.sprint2.yml` was built and started with all nine containers; the Users container reported healthy. A user registered through Service 1 was subsequently visible through the shared SQLite Users database from Services 3, 8, and 9. **Passing unit tests and container startup do not by themselves establish that every cross-service end-to-end workflow has been retested.**

The final individual coverage recorded for Rawan's services was **84%** (Service 3), **86%** (Service 8), and **87%** (Service 9). These are individual service results, not nine-service coverage.

## Quick start: Docker Compose (recommended)

### Requirements

- Docker Engine with Compose v2 (Docker Desktop or Colima on macOS)
- A local `.env` containing a nonempty shared `JWT_SECRET_KEY`
- Free host ports for the services that publish ports

```bash
git clone https://github.com/rae82aub/HanaaBallout_HusseinChamseddine_RawanElAnouti.git
cd HanaaBallout_HusseinChamseddine_RawanElAnouti
git switch sprint2-team-integration
cp .env.example .env
```

Open `.env` locally and set `JWT_SECRET_KEY` to a strong secret. **Do not commit `.env`, passwords, or JWT access tokens.** All services validating tokens must use the same key.

```bash
docker compose -f compose.sprint2.yml config --services
docker compose -f compose.sprint2.yml config --quiet
docker compose -f compose.sprint2.yml up -d --build
docker compose -f compose.sprint2.yml ps
```

The Compose project uses named volumes to keep SQLite data across container recreation. **Do not use `down -v` unless you deliberately want to remove the project's database volumes.**

To view logs or stop the deployment:

```bash
docker compose -f compose.sprint2.yml logs --tail=50
docker compose -f compose.sprint2.yml down
```

### Networking and host ports

Within Docker, services reach one another by Compose DNS names, for example `http://users:5000` and `http://notifications:5008`. In the tested configuration, Users, Threats, Logs, Reports, Notifications, and Playbooks publish host loopback ports. The Assets, Incidents, and Vulnerabilities services are reachable within the Compose network, but **are not published to the host by default** in `compose.sprint2.yml`.

| Published endpoint | Host URL (default) |
|---|---|
| Users | `http://127.0.0.1:5000` |
| Threats | `http://127.0.0.1:5004` |
| Audit Logs | `http://127.0.0.1:5005` |
| Reports | `http://127.0.0.1:5006` |
| Notifications | `http://127.0.0.1:5008` |
| Playbooks | `http://127.0.0.1:5009` |

Host-port overrides available for the existing team services: `USERS_HOST_PORT`, `THREATS_HOST_PORT`, `LOGS_HOST_PORT`, and `REPORTS_HOST_PORT`. For example, set `USERS_HOST_PORT=15000` in your local environment if port 5000 is occupied.

> The standalone `compose.rawan.yml` and `docker-compose.yml` are retained for individual/team workflows. For the **nine-service integrated deployment**, use `compose.sprint2.yml`.

### Validate the shared Users database

Create a Regular Employee using Service 1's registration endpoint or log in with an existing test account. For example, send a `POST` to `http://127.0.0.1:5000/Hanaa-Ballout/users/register` with a valid test user's details. Then verify that Services 3, 8, and 9 see the same user:

```bash
for service in incidents notifications playbooks; do
  docker compose -f compose.sprint2.yml exec -T "$service" \
    python -c 'from database import get_users_connection; c=get_users_connection(); print(c.execute("SELECT COUNT(*) FROM users").fetchone()[0]); c.close()'
done
```

Service 3 is configured with `NOTIFICATION_SERVICE_URL=http://notifications:5008` in the integrated Compose file. Its incident-assignment-to-notification behavior should be validated separately using authenticated API requests before claiming full end-to-end verification.

## Local development and automated testing

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate                   # macOS/Linux
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
```

**Dependency note:** Service 1 imports `flask_limiter`. Verify that your installed runtime dependencies provide Flask-Limiter. If your environment reports `ModuleNotFoundError: No module named 'flask_limiter'`, install it with `python -m pip install Flask-Limiter`, and ensure the project's dependency manifest is updated before a clean installation or deployment.

Test each service from its own directory to avoid Python module name clashes (`app.py`, `database.py`):

```bash
for service in \
  service1_users service2_assets service3_incidents \
  service4_threats service5_logs service6_reports \
  Service7_vulnerabilities service8_notifications service9_playbooks
do
  echo "===== $service ====="
  (cd "$service" && ../.venv/bin/python -m pytest tests/ -q) || exit 1
done
```

Service 1's test fixtures initialize a temporary database before resetting its rate limiter. Do not remove the `client` dependency from the `reset_rate_limiter` fixture in `service1_users/tests/conftest.py`.

A representative coverage command, run from a service directory:

```bash
../.venv/bin/python -m pytest tests/ --cov=app --cov=database --cov-report=term-missing
```

Use the service's `Makefile` targets for builds and tests; for Services 4–6, the documented workflow is:

```bash
for service in service4_threats service5_logs service6_reports; do
  make -C "$service" install
  make -C "$service" clean build package test
done
```

## Authentication and API use

The service APIs use JWT access tokens issued by Service 1. Most protected operations require the `Authorization: Bearer <token>` header. Account roles include **Security Administrator, Security Analyst, Auditor, and Regular Employee**; permissions differ by endpoint.

Login endpoint: `POST /Hanaa-Ballout/users/login` (Users service, port 5000).

Representative routes (see each service's `app.py` and the `postman/` collections for the complete API):

| Service | Method | Path |
|---|---|---|
| Users | POST | `/Hanaa-Ballout/users/register` |
| Users | POST | `/Hanaa-Ballout/users/login` |
| Assets | GET | `/Hanaa-Ballout/assets` |
| Incidents | GET, POST | `/Rawan-El-Anouti/incidents` |
| Incidents | PUT | `/Rawan-El-Anouti/incidents/<incident_id>/assign` |
| Notifications | GET | `/Rawan-El-Anouti/notifications/user/<user_id>` |
| Playbooks | GET, POST | `/Rawan-El-Anouti/playbooks` |
| Playbooks | GET | `/Rawan-El-Anouti/playbooks/<playbook_id>` |
| Threats | GET | `/Hussein-Chamseddine/threats` |
| Logs | GET | `/Hussein-Chamseddine/logs` |
| Reports | GET | `/Hussein-Chamseddine/reports/summary` |

Examples of error conditions: invalid input (400), missing/invalid JWT (401), insufficient permissions (403), missing resource (404), unexpected internal error (500), and unavailable required dependency/readiness (503). Certain services also use 409 for duplicates and 429 for rate-limit enforcement.

For Services 3, 8, and 9, `/health` reports process health and `/ready` checks required SQLite dependencies. HTTP 500 was validated with controlled automated Flask requests; do not describe that particular evidence as a live Postman 500 response.

## Profiling and professional enhancements

- **Service 3:** pagination to bound incident-list responses; health/readiness; secure JWT configuration.
- **Service 8:** paginated notification lists; health/readiness; secure JWT configuration.
- **Service 9:** SQLite index on ordered response actions; health/readiness; secure JWT configuration.
- **Service 1:** registration/authentication and rate limiting.
- **Service 4:** threat request quotas and performance profiling.
- **Service 5:** indexed audit log retrieval and benchmark scripts.
- **Service 6:** circuit breaker for report dependencies, timeout controls, and optional SQLite fallback.

To reproduce Hussein's profiling measurements, the merged repository includes:

```bash
.venv/bin/python benchmarks/profile_service.py 4 /tmp/eece435l-profile/service4
.venv/bin/python benchmarks/profile_service.py 5 /tmp/eece435l-profile/service5
.venv/bin/python benchmarks/profile_service.py 6 /tmp/eece435l-profile/service6
.venv/bin/python benchmarks/log_indexes.py /tmp/eece435l-profile/index-benchmark.json
```

Refer to the `profiling/` and `profiling_results/` directories, the team's Sprint II report, and `sprint2_evidence/` for baseline/optimized comparisons and execution screenshots. Profiling tools include `cProfile`, `line_profiler`, and `memory_profiler`.

### Service 4–6 settings

| Variable | Meaning |
|---|---|
| `THREATS_DB_PATH` | Threat SQLite database location |
| `AUDIT_DB_PATH` | Audit SQLite database location |
| `THREAT_RATE_LIMIT` | Allowed requests per user in the configured window (default 60) |
| `THREAT_RATE_WINDOW_SECONDS` | Rate-limit window (default 60 seconds) |
| `REPORT_FAILURE_THRESHOLD` | Consecutive failures to open a report's circuit (default 3) |
| `REPORT_TIMEOUT_SECONDS` | HTTP dependency timeout (default 5) |
| `REPORT_RECOVERY_SECONDS` | Time before circuit recovery probe (default 15) |
| `REPORT_SQLITE_FALLBACK` | Enable local SQLite report fallback (disabled in the integrated Compose setup) |

### Git workflow

| Branch | Contribution |
|---|---|
| `sprint2-rawan` | Rawan's Services 3, 8, and 9 |
| `hana-services1-2-7-SPRINT2` | Hanaa's Services 1, 2, and 7 |
| `sprint2` | Hussein's Services 4, 5, and 6 |
| `sprint2-team-integration` | Combined Sprint II implementation |

The integration branch incorporates merge commits `c1b31e6` (Hanaa) and `72ba22c` (Hussein), with follow-up integration adjustments for Service 1's test fixture, Services 8/9 database paths, and the nine-service Docker Compose file. Keep individual branches intact; publish and verify the integration branch before using it as the team's final GitHub reference.

## Security and data handling

- Treat `.env`, JWTs, database contents, and administrator credentials as local/private.
- Never commit production secrets or login tokens in Postman collections.
- Use disposable data and isolated databases for fault-injection or destructive testing.
- Retain named volumes for persistence; `docker compose down -v` destroys them.
- Do not use the Flask development server as a production deployment server.
