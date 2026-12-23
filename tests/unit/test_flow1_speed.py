"""Measure and guard the two-second budget of flow 1 (`raksa check --fast`).

Running this file directly prints the benchmark table:

    uv run --no-sync python tests/unit/test_flow1_speed.py

Cold runs start a fresh `uv run --no-sync raksa check --fast` process each time
(fresh interpreter and imports). Warm runs invoke the Typer app in one process,
so they measure the check without interpreter and import start-up.
"""

from __future__ import annotations

import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raksa_cli.main import app

RUNS = 20
SIZES = (50, 500, 2000)
# Generous ceilings: several times the measured p95 on the test machine, so a
# large regression fails while ordinary machine noise does not.
COLD_LIMIT_SECONDS = 3.0
WARM_LIMIT_SECONDS = 2.0

_HEADER = "from fastapi import Depends, FastAPI\n\napp = FastAPI()\n"


def make_source(lines: int) -> str:
    """Return a valid Python file of exactly `lines` lines."""
    filler = [f"VALUE_{index} = {index}" for index in range(lines - len(_HEADER.splitlines()))]
    return _HEADER + "\n".join(filler) + "\n"


def percentile(values: list[float], fraction: float) -> float:
    """Return the linear-interpolated percentile of a list of durations."""
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def cold_runs(path: Path, runs: int = RUNS) -> list[float]:
    """Measure `runs` cold `raksa check --fast` processes on one file."""
    durations: list[float] = []
    for _ in range(runs):
        started = time.perf_counter()
        result = subprocess.run(  # noqa: S603
            ["uv", "run", "--no-sync", "raksa", "check", "--fast", str(path)],  # noqa: S607
            capture_output=True,
            text=True,
        )
        durations.append(time.perf_counter() - started)
        assert result.returncode == 0, result.stderr
    return durations


def warm_runs(runner: CliRunner, path: Path, runs: int = RUNS) -> list[float]:
    """Measure `runs` in-process `raksa check --fast` calls, after one warm-up."""
    args = ["check", "--fast", str(path)]
    warmup = runner.invoke(app, args)
    assert warmup.exit_code == 0, warmup.output
    durations: list[float] = []
    for _ in range(runs):
        started = time.perf_counter()
        result = runner.invoke(app, args)
        durations.append(time.perf_counter() - started)
        assert result.exit_code == 0, result.output
    return durations


def machine() -> str:
    """Describe the machine and command environment of a measurement."""
    uv = subprocess.run(["uv", "--version"], capture_output=True, text=True, check=True)  # noqa: S607
    return (
        f"{platform.platform()} ({platform.machine()}), "
        f"CPython {sys.version.split()[0]}, {uv.stdout.strip()}"
    )


@pytest.mark.parametrize("lines", SIZES)
def test_generated_files_have_the_requested_line_count(lines: int) -> None:
    assert len(make_source(lines).splitlines()) == lines


@pytest.mark.parametrize("lines", SIZES)
def test_a_warm_check_stays_well_inside_the_budget(lines: int) -> None:
    with tempfile.TemporaryDirectory(prefix="flow1-warm-") as directory:
        target = Path(directory) / f"app_{lines}.py"
        target.write_text(make_source(lines))

        durations = warm_runs(CliRunner(), target, runs=5)

    assert statistics.median(durations) < WARM_LIMIT_SECONDS


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is required for cold process timing")
@pytest.mark.parametrize("lines", (50, 2000))
def test_a_cold_check_stays_well_inside_the_budget(lines: int) -> None:
    with tempfile.TemporaryDirectory(prefix="flow1-cold-") as directory:
        target = Path(directory) / f"app_{lines}.py"
        target.write_text(make_source(lines))

        duration = cold_runs(target, runs=1)[0]

    assert duration < COLD_LIMIT_SECONDS


def main() -> None:
    """Print the cold and warm p50/p95 table for the benchmark document."""
    print(f"Machine: {machine()}")
    print("Command (cold): uv run --no-sync raksa check --fast <file>")
    print("Command (warm): CliRunner.invoke(app, ['check', '--fast', <file>])")
    print(f"Runs per cell: {RUNS}")
    print()
    print("| Lines | Cold p50 (s) | Cold p95 (s) | Warm p50 (s) | Warm p95 (s) |")
    print("| ---: | ---: | ---: | ---: | ---: |")
    runner = CliRunner()
    with tempfile.TemporaryDirectory(prefix="flow1-bench-") as directory:
        for lines in SIZES:
            target = Path(directory) / f"app_{lines}.py"
            target.write_text(make_source(lines))
            cold = cold_runs(target)
            warm = warm_runs(runner, target)
            print(
                f"| {lines} | {statistics.median(cold):.3f} | {percentile(cold, 0.95):.3f} "
                f"| {statistics.median(warm):.3f} | {percentile(warm, 0.95):.3f} |"
            )
        started = time.perf_counter()
        subprocess.run(
            ["uv", "run", "--no-sync", "raksa", "version"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        )
        print(f"\nCold `raksa version` (start-up baseline): {time.perf_counter() - started:.3f} s")


if __name__ == "__main__":
    main()
