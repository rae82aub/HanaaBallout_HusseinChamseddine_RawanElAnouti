"""Measure the Service 5 user and severity queries before and after index creation."""

import argparse
import importlib.util
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
ROWS, USERS, REPEATS, EXECUTIONS = 120_000, 2_401, 5, 40
QUERIES = {
    "by_user": ("SELECT * FROM logs WHERE user_id = ? ORDER BY log_id", (41,)),
    "by_severity": ("SELECT * FROM logs WHERE severity = ? ORDER BY log_id", ("Critical",)),
    "by_user_and_severity": (
        "SELECT * FROM logs WHERE user_id = ? AND severity = ? ORDER BY log_id", (41, "Critical"),
    ),
}


def measure(connection):
    results = {}
    for label, (sql, values) in QUERIES.items():
        plan = [row[-1] for row in connection.execute("EXPLAIN QUERY PLAN " + sql, values)]
        rows = connection.execute(sql, values).fetchall()
        samples = []
        for _ in range(REPEATS):
            start = perf_counter()
            for _ in range(EXECUTIONS):
                connection.execute(sql, values).fetchall()
            samples.append(1000 * (perf_counter() - start) / EXECUTIONS)
        results[label] = dict(plan=plan, returned_rows=len(rows), query_ms=samples,
                              median_query_ms=median(samples))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("logs_db", ROOT / "service5_logs" / "database.py")
    database = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(database)
    with TemporaryDirectory(prefix="eece435l-log-index-") as folder:
        path = Path(folder) / "benchmark.db"
        os.environ["AUDIT_DB_PATH"] = str(path)
        database.init_db()
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("DROP INDEX IF EXISTS logs_user_id_idx")
            connection.execute("DROP INDEX IF EXISTS logs_severity_idx")
            connection.executemany(
                "INSERT INTO logs (user_id, action, description, severity, related_service) "
                "VALUES (?, 'Review', 'Synthetic index workload', ?, 'Security Lab')",
                ((i % USERS + 1, "Critical" if i % 100 == 40 else "Information") for i in range(ROWS)),
            )
        with closing(sqlite3.connect(path)) as connection:
            before = measure(connection)
        start = perf_counter()
        database.init_db()
        creation_ms = 1000 * (perf_counter() - start)
        with closing(sqlite3.connect(path)) as connection:
            after = measure(connection)
            indexes = [row[1] for row in connection.execute("PRAGMA index_list(logs)")]
        assert set(indexes) == {"logs_user_id_idx", "logs_severity_idx"}
        for label in QUERIES:
            assert before[label]["returned_rows"] == after[label]["returned_rows"] > 0
        assert "logs_user_id_idx" in after["by_user"]["plan"][0]
        assert "logs_severity_idx" in after["by_severity"]["plan"][0]
    result = dict(sqlite=sqlite3.sqlite_version, seeded_rows=ROWS, distinct_users=USERS,
                  executes_per_sample=EXECUTIONS, queries=QUERIES, index_creation_ms=creation_ms,
                  indexes=indexes, before=before, after=after)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(result, indent=2) + "\n"
    args.output.write_text(text)
    print(text, end="")


if __name__ == "__main__":
    main()
