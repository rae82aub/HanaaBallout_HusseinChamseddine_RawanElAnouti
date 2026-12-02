import cProfile
import inspect
import pstats
import sys
from pathlib import Path

import pytest
from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryProfiler
from memory_profiler import show_results

sys.path.insert(0, str(Path.cwd()))

mode = sys.argv[1]
phase = sys.argv[2]

output = Path("profiling_results") / phase
output.mkdir(parents=True, exist_ok=True)

cpu = cProfile.Profile()
line = LineProfiler()
memory = MemoryProfiler()

targets = [
    "register_user",
    "login_user",
    "get_all_users",
    "get_user_by_username",
    "add_asset",
    "get_all_assets",
    "search_assets",
    "add_vulnerability",
    "get_all_vulnerabilities",
    "search_vulnerabilities",
    "get_connection",
    "get_db_connection",
    "get_users_connection",
]

registered = set()


class ProfilingPlugin:

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item):

        for module_name in ("app", "database"):
            module = sys.modules.get(module_name)

            if module is None:
                continue

            for name in targets:
                function = getattr(module, name, None)

                if inspect.isfunction(function):
                    function = inspect.unwrap(function)

                    if function not in registered:
                        if mode == "line":
                            line.add_function(function)
                        elif mode == "memory":
                            memory.add_function(function)

                        registered.add(function)

        profiler = {
            "cpu": cpu,
            "line": line,
            "memory": memory,
        }[mode]

        if mode == "cpu":
            profiler.enable()
        else:
            profiler.enable_by_count()

        try:
            yield
        finally:
            if mode == "cpu":
                profiler.disable()
            else:
                profiler.disable_by_count()


result = pytest.main(
    ["tests", "-q", "--disable-warnings"],
    plugins=[ProfilingPlugin()],
)

report = output / f"{mode}.txt"

with report.open("w", encoding="utf-8") as file:

    if mode == "cpu":
        cpu.dump_stats(str(output / "cpu.prof"))

        stats = pstats.Stats(cpu, stream=file)
        stats.strip_dirs()
        stats.sort_stats("cumulative")
        stats.print_stats(25)
        stats.print_stats(r"app\.py|database\.py")

    elif mode == "line":
        line.print_stats(stream=file)

    elif mode == "memory":
        show_results(memory, stream=file)

print(f"Profiling report saved: {report}")

sys.exit(result)
