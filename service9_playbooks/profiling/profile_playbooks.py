import cProfile
import io
import pstats
import sqlite3
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path

from line_profiler import LineProfiler


with tempfile.TemporaryDirectory() as temp_dir:
    db_path = Path(temp_dir) / "playbooks_profile.db"
    connection = sqlite3.connect(db_path)

    connection.execute("""
        CREATE TABLE response_actions (
            action_id INTEGER PRIMARY KEY,
            playbook_id INTEGER NOT NULL,
            action_description TEXT NOT NULL,
            step_number INTEGER NOT NULL,
            status TEXT NOT NULL
        )
    """)

    connection.executemany(
        """
        INSERT INTO response_actions
        (action_id, playbook_id, action_description, step_number, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        [
            (i, 1, f"Response action {i}", i, "Pending")
            for i in range(1, 10001)
        ]
    )
    connection.commit()

    def retrieve_all_actions():
        return connection.execute(
            """
            SELECT * FROM response_actions
            WHERE playbook_id = ?
            ORDER BY step_number ASC
            """,
            (1,)
        ).fetchall()

    print("=== Service 9 Baseline Profiling ===")

    cpu_profiler = cProfile.Profile()
    cpu_profiler.enable()

    start = time.perf_counter()
    results = retrieve_all_actions()
    elapsed = time.perf_counter() - start

    cpu_profiler.disable()

    print(f"Records retrieved: {len(results)}")
    print(f"Execution time: {elapsed:.6f} seconds")

    output = io.StringIO()
    pstats.Stats(cpu_profiler, stream=output).sort_stats(
        "cumulative"
    ).print_stats(10)

    print("\n=== CPU Profiling ===")
    print(output.getvalue())

    line_profiler = LineProfiler()
    line_profiler(retrieve_all_actions)()

    print("\n=== Line Profiling ===")
    line_profiler.print_stats()

    tracemalloc.start()
    memory_results = retrieve_all_actions()
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print("\n=== Memory Profiling ===")
    print(f"Current memory: {current / 1024:.2f} KiB")
    print(f"Peak memory: {peak / 1024:.2f} KiB")


    # Benchmark indexed versus non-indexed retrieval.
    # Distribute records across multiple playbooks.
    connection.execute(
        "UPDATE response_actions SET playbook_id = (action_id % 100) + 1"
    )
    connection.commit()

    def benchmark(repetitions=200):
        timings = []
        for _ in range(repetitions):
            start = time.perf_counter()
            connection.execute(
                """
                SELECT * FROM response_actions
                WHERE playbook_id = ?
                ORDER BY step_number ASC
                """,
                (1,)
            ).fetchall()
            timings.append(time.perf_counter() - start)
        return statistics.median(timings)

    before = benchmark()

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_actions_playbook_step
        ON response_actions(playbook_id, step_number)
    """)

    after = benchmark()

    reduction = (1 - after / before) * 100

    print("\n=== Service 9 Index Performance Comparison ===")
    print(f"Without index: {before:.6f} seconds")
    print(f"With index:    {after:.6f} seconds")
    print(f"Time reduction: {reduction:.2f}%")

    plan = connection.execute(
        """
        EXPLAIN QUERY PLAN
        SELECT * FROM response_actions
        WHERE playbook_id = ?
        ORDER BY step_number ASC
        """,
        (1,)
    ).fetchall()

    print("\n=== Indexed Query Plan ===")
    for row in plan:
        print(row)


    connection.close()
