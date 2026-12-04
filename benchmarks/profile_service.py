"""Profile real Flask routes on deterministic, disposable SQLite datasets."""

import argparse
import cProfile
import importlib.util
from inspect import unwrap
import json
import os
import platform
import pstats
import sqlite3
import statistics
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from flask_jwt_extended import create_access_token
from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryProfiler, show_results

ROOT = Path(__file__).resolve().parents[1]
SERVICES = {
    "4": ("service4_threats", "threats", "get_all_threats", 2_000),
    "5": ("service5_logs", "logs", "get_all_logs", 4_000),
    "6": ("service6_reports", "reports/activity", "activity_report", 30_000),
}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def create_fixture(workdir, folder, row_count):
    users = workdir / "users.db"
    with closing(sqlite3.connect(users)) as connection, connection:
        connection.execute(
            "CREATE TABLE users (user_id INTEGER PRIMARY KEY, username TEXT, role TEXT, account_status TEXT)"
        )
        connection.execute("INSERT INTO users VALUES (1, 'profiler', 'Auditor', 'Active')")

    threats = workdir / "service4_threats" / "database.db"
    logs = workdir / "service5_logs" / "database.db"
    for path in (threats, logs):
        path.parent.mkdir()
    os.environ.update(
        JWT_SECRET_KEY="synthetic-key-used-only-in-profiling",
        USERS_DB_PATH=str(users),
        THREATS_DB_PATH=str(threats),
        AUDIT_DB_PATH=str(logs),
    )

    for directory, path in [("service4_threats", threats), ("service5_logs", logs)]:
        database = load(directory + "_db", ROOT / directory / "database.py")
        database.DATABASE = str(path)
        database.init_db()
        if directory == folder:
            sys.modules["database"] = database

    if folder == "service4_threats":
        with closing(sqlite3.connect(threats)) as connection, connection:
            connection.executemany(
                "INSERT INTO threats (threat_type, threat_value, description, severity, source) "
                "VALUES ('Domain', ?, 'Synthetic indicator', ?, 'Profile fixture')",
                ((f"sample-{i}.example", ("High", "Critical")[i % 2]) for i in range(row_count)),
            )
    else:
        actions = ("Login succeeded", "Failed login", "Updated record", "Viewed report")
        with closing(sqlite3.connect(logs)) as connection, connection:
            connection.executemany(
                "INSERT INTO logs (user_id, action, description, severity, related_service) "
                "VALUES (?, ?, 'Synthetic activity', 'Information', 'Profile fixture')",
                ((1 + i % 250, actions[i % len(actions)]) for i in range(row_count)),
            )

    sys.path.insert(0, str(ROOT / folder))
    module = load(folder + "_profiled", ROOT / folder / "app.py")
    module.PROJECT_DIR = workdir
    module.app.config.update(TESTING=True)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=SERVICES)
    parser.add_argument("output", type=Path)
    parser.add_argument("--requests", type=int, default=24)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if min(args.requests, args.repeats) < 1:
        parser.error("requests and repeats must be positive")
    args.output.mkdir(parents=True, exist_ok=True)
    folder, endpoint, function, row_count = SERVICES[args.service]
    sys.path.insert(0, str(ROOT))

    with TemporaryDirectory(prefix="eece435l-profile-") as workdir:
        module = create_fixture(Path(workdir), folder, row_count)
        client = module.app.test_client()
        with module.app.app_context():
            headers = {"Authorization": "Bearer " + create_access_token(identity="1")}

        def workload(count):
            for _ in range(count):
                response = client.get(f"/Hussein-Chamseddine/{endpoint}", headers=headers)
                assert response.status_code == 200, response.get_data(as_text=True)
                if args.service == "6":
                    assert response.json["report"]["total_user_activities"] == row_count
                else:
                    assert response.json["count"] == row_count

        workload(2)
        samples = []
        for _ in range(args.repeats):
            start = perf_counter()
            workload(args.requests)
            samples.append(perf_counter() - start)

        cpu = cProfile.Profile()
        cpu.runcall(workload, args.requests)
        cpu.dump_stats(str(args.output / "cpu.prof"))
        with (args.output / "cpu.txt").open("w") as stream:
            pstats.Stats(cpu, stream=stream).strip_dirs().sort_stats("cumulative").print_stats(40)

        view = unwrap(getattr(module, function))
        line = LineProfiler(view)
        line.runcall(workload, args.requests)
        with (args.output / "line.txt").open("w") as stream:
            line.print_stats(stream=stream)

        memory = MemoryProfiler(backend="psutil")
        memory.add_function(view)
        memory.enable_by_count()
        try:
            workload(2)
        finally:
            memory.disable_by_count()
        with (args.output / "memory.txt").open("w") as stream:
            show_results(memory, stream=stream)

        metadata = dict(service=folder, endpoint=endpoint, seeded_rows=row_count,
                        requests_per_sample=args.requests, timing_repeats=args.repeats,
                        line_requests=args.requests, cpu_requests=args.requests, memory_requests=2,
                        python=sys.version.split()[0], platform=platform.platform(),
                        sqlite=sqlite3.sqlite_version, wall_seconds=samples,
                        median_wall_seconds=statistics.median(samples),
                        median_ms_per_request=1000 * statistics.median(samples) / args.requests)
        (args.output / "workload.json").write_text(json.dumps(metadata, indent=2) + "\n")
        print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
