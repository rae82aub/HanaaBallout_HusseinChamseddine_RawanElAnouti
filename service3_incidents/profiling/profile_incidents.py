import cProfile
import io
import pstats
import sqlite3
import tempfile
import time
import tracemalloc
from pathlib import Path

from line_profiler import LineProfiler

# Create an isolated temporary SQLite database.
with tempfile.TemporaryDirectory() as temp_dir:
    db_path = Path(temp_dir) / "profiling.db"

    connection = sqlite3.connect(db_path)
    connection.execute("""
        CREATE TABLE incidents (
            incident_id INTEGER PRIMARY KEY,
            title TEXT,
            severity TEXT,
            status TEXT
        )
    """)

    # Insert repeatable test data.
    connection.executemany(
        """
        INSERT INTO incidents
        (incident_id, title, severity, status)
        VALUES (?, ?, ?, ?)
        """,
        [
            (i, f"Incident {i}", "High", "Open")
            for i in range(1, 10001)
        ]
    )
    connection.commit()

    def retrieve_open_incidents():
        return connection.execute(
            "SELECT * FROM incidents WHERE status = ?",
            ("Open",)
        ).fetchall()

    # CPU profiling
    profiler = cProfile.Profile()
    profiler.enable()

    start = time.perf_counter()
    results = retrieve_open_incidents()
    elapsed = time.perf_counter() - start

    profiler.disable()

    print(f"Records retrieved: {len(results)}")
    print(f"Execution time: {elapsed:.6f} seconds")

    stream = io.StringIO()
    stats = pstats.Stats(profiler, stream=stream)
    stats.sort_stats("cumulative").print_stats(10)

    print("\n=== CPU Profiling ===")
    print(stream.getvalue())

    # Line-by-line profiling
    line_profiler = LineProfiler()
    wrapped = line_profiler(retrieve_open_incidents)
    wrapped()

    print("\n=== Line Profiling ===")
    line_profiler.print_stats()

    # Memory profiling
    tracemalloc.start()
    retrieve_open_incidents()
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print("\n=== Memory Profiling ===")
    print(f"Current memory: {current / 1024:.2f} KiB")
    print(f"Peak memory: {peak / 1024:.2f} KiB")


    # Compare full retrieval with paginated retrieval.
    import statistics

    def retrieve_page():
        return connection.execute(
            """
            SELECT * FROM incidents
            WHERE status = ?
            ORDER BY incident_id DESC
            LIMIT ? OFFSET ?
            """,
            ("Open", 50, 0)
        ).fetchall()

    def benchmark(func, repetitions=100):
        timings = []
        for _ in range(repetitions):
            start = time.perf_counter()
            result = func()
            timings.append(time.perf_counter() - start)
        return len(result), statistics.median(timings)

    full_count, full_time = benchmark(retrieve_open_incidents)
    page_count, page_time = benchmark(retrieve_page)

    print("\n=== Before and After Optimization ===")
    print(f"Before: {full_count} records in {full_time:.6f} seconds")
    print(f"After:  {page_count} records in {page_time:.6f} seconds")
    print(f"Time reduction: {(1 - page_time / full_time) * 100:.2f}%")


    connection.close()
