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

# Temporary database: existing Sprint 1 and Docker data remain untouched.
with tempfile.TemporaryDirectory() as temp_dir:
    db_path = Path(temp_dir) / "notifications_profile.db"
    connection = sqlite3.connect(db_path)

    connection.execute("""
        CREATE TABLE notifications (
            notification_id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            notification_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            creation_date TEXT DEFAULT CURRENT_TIMESTAMP,
            read_date TEXT
        )
    """)

    connection.executemany(
        """
        INSERT INTO notifications
        (notification_id, user_id, title, message,
         notification_type, severity, status)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                i,
                2,
                f"Notification {i}",
                "Simulated security alert",
                "Security Alert",
                "High",
                "Unread"
            )
            for i in range(1, 10001)
        ]
    )
    connection.commit()

    def retrieve_all_notifications():
        return connection.execute(
            """
            SELECT * FROM notifications
            WHERE user_id = ?
            ORDER BY creation_date DESC
            """,
            (2,)
        ).fetchall()

    # CPU profiling
    cpu_profiler = cProfile.Profile()
    cpu_profiler.enable()

    start = time.perf_counter()
    results = retrieve_all_notifications()
    elapsed = time.perf_counter() - start

    cpu_profiler.disable()

    print("=== Service 8 Baseline Profiling ===")
    print(f"Records retrieved: {len(results)}")
    print(f"Execution time: {elapsed:.6f} seconds")

    output = io.StringIO()
    pstats.Stats(cpu_profiler, stream=output).sort_stats(
        "cumulative"
    ).print_stats(10)

    print("\n=== CPU Profiling ===")
    print(output.getvalue())

    # Line-level profiling
    line_profiler = LineProfiler()
    line_profiler(retrieve_all_notifications)()

    print("\n=== Line Profiling ===")
    line_profiler.print_stats()

    # Memory profiling
    tracemalloc.start()
    memory_results = retrieve_all_notifications()
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print("\n=== Memory Profiling ===")
    print(f"Current memory: {current / 1024:.2f} KiB")
    print(f"Peak memory: {peak / 1024:.2f} KiB")

    del memory_results

    # Compare full retrieval against paginated retrieval.
    def retrieve_notification_page():
        return connection.execute(
            """
            SELECT * FROM notifications
            WHERE user_id = ?
            ORDER BY creation_date DESC, notification_id DESC
            LIMIT ? OFFSET ?
            """,
            (2, 50, 0)
        ).fetchall()

    def benchmark(func, repetitions=100):
        timings = []

        for _ in range(repetitions):
            start = time.perf_counter()
            rows = func()
            timings.append(time.perf_counter() - start)

        return len(rows), statistics.median(timings)

    full_count, full_time = benchmark(retrieve_all_notifications)
    page_count, page_time = benchmark(retrieve_notification_page)

    reduction = (1 - page_time / full_time) * 100

    print("\n=== Service 8 Pagination Performance Comparison ===")
    print(f"Before: {full_count} records in {full_time:.6f} seconds")
    print(f"After:  {page_count} records in {page_time:.6f} seconds")
    print(f"Time reduction: {reduction:.2f}%")


    connection.close()
