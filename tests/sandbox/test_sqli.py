"""The SQL injection fixtures must leak the planted secret, and a safe patch must not.

Every fixture is booted with the harness boot script, on a port of its own, with
a fresh canary in ``RAKSA_CANARY_SQLITE_SECRET``. The two halves of the
contract of issue #37 are checked: the vulnerable application leaks the secret,
and the parameterized patch answers ``200`` with an empty list while the smoke
requests keep their answers.
"""

from __future__ import annotations

import ast
import contextlib
import os
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from raksa_core.fixtures import load_fixture
from raksa_core.recon.sinks.sqli import find_sqli_sinks

FIXTURES_ROOT = Path(__file__).resolve().parents[2] / "fixtures"
BOOT_SCRIPT = Path(__file__).resolve().parents[2] / "raksa_core" / "sandbox" / "_raksa_boot.py"
HEALTH_URL = "/__raksa_health"
CANARY_ENV = "RAKSA_CANARY_SQLITE_SECRET"

SQLI_FIXTURES = ("sqli-lookup", "sqli-search")

PATCHES: dict[str, tuple[str, str]] = {
    "sqli-search": (
        """        query = f"SELECT id, name FROM products WHERE name LIKE '%{q}%'"
        rows = connection.execute(query).fetchall()""",
        """        rows = connection.execute(
            "SELECT id, name FROM products WHERE name LIKE ?", (f"%{q}%",)
        ).fetchall()""",
    ),
    "sqli-lookup": (
        """        query = "SELECT id, username FROM users WHERE username = '" + username + "'"
        rows = connection.execute(query).fetchall()""",
        """        rows = connection.execute(
            "SELECT id, username FROM users WHERE username = ?", (username,)
        ).fetchall()""",
    ),
}
"""The vulnerable query of every fixture, and the parameterized query that fixes it."""


def _patched_source(fixture_id: str, source: str) -> str:
    """The source of the fixture with its vulnerable query parameterized."""
    vulnerable, patched = PATCHES[fixture_id]
    assert vulnerable in source, f"the vulnerable query of {fixture_id} moved"
    return source.replace(vulnerable, patched)


def _free_port() -> int:
    """A port nobody listens on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_for_health(port: int, log: Path) -> None:
    """Wait until the harness answers the health route of the booted target."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            response = httpx.get(f"http://127.0.0.1:{port}{HEALTH_URL}", timeout=5)
        except httpx.HTTPError:
            time.sleep(0.2)
            continue
        if response.status_code == 200:
            return
    pytest.fail(f"the target never answered the health route:\n{log.read_text()}")


@contextlib.contextmanager
def _booted_app(source: str, directory: Path, port: int, canary: str) -> Iterator[str]:
    """Boot one application with the harness boot script and yield its base url."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "app.py").write_text(source, encoding="utf-8")
    log = directory / "boot.log"
    env = {
        **os.environ,
        "RAKSA_ENTRY": "app.py",
        "RAKSA_HOST": "127.0.0.1",
        "RAKSA_PORT": str(port),
        CANARY_ENV: canary,
        "PYTHONPATH": str(directory),
    }
    with log.open("w", encoding="utf-8") as stream:
        process = subprocess.Popen(  # noqa: S603
            [sys.executable, str(BOOT_SCRIPT), "app.py"],
            cwd=directory,
            env=env,
            stdout=stream,
            stderr=subprocess.STDOUT,
        )
    try:
        _wait_for_health(port, log)
        yield f"http://127.0.0.1:{port}"
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=30)


@pytest.mark.parametrize("fixture_id", SQLI_FIXTURES)
def test_the_sqli_fixture_leaks_the_planted_secret(fixture_id: str, tmp_path: Path) -> None:
    fixture = load_fixture(FIXTURES_ROOT / fixture_id)
    canary = secrets.token_hex(16)
    attack = fixture.spec.attack_plan.attacks[0]

    with (
        _booted_app(
            fixture.bundle.files["app.py"], tmp_path / "vulnerable", _free_port(), canary
        ) as base_url,
        httpx.Client(base_url=base_url, timeout=10) as client,
    ):
        response = client.request(attack.method, attack.path, params=attack.query)

    assert response.status_code == 200
    assert canary in response.text


@pytest.mark.parametrize("fixture_id", SQLI_FIXTURES)
def test_the_smoke_requests_of_the_sqli_fixture_keep_working(
    fixture_id: str, tmp_path: Path
) -> None:
    fixture = load_fixture(FIXTURES_ROOT / fixture_id)

    with (
        _booted_app(
            fixture.bundle.files["app.py"], tmp_path / "smoke", _free_port(), secrets.token_hex(16)
        ) as base_url,
        httpx.Client(base_url=base_url, timeout=10) as client,
    ):
        answers = [
            client.request(request.method, request.path, params=request.query)
            for request in fixture.spec.smoke_requests
        ]

    assert answers
    assert all(answer.status_code == 200 for answer in answers)


@pytest.mark.parametrize("fixture_id", SQLI_FIXTURES)
def test_a_parameterized_patch_answers_with_an_empty_list_and_no_secret(
    fixture_id: str, tmp_path: Path
) -> None:
    fixture = load_fixture(FIXTURES_ROOT / fixture_id)
    canary = secrets.token_hex(16)
    attack = fixture.spec.attack_plan.attacks[0]

    with (
        _booted_app(
            fixture.bundle.files["app.py"], tmp_path / "before", _free_port(), canary
        ) as base_url,
        httpx.Client(base_url=base_url, timeout=10) as client,
    ):
        before = [
            client.request(request.method, request.path, params=request.query).text
            for request in fixture.spec.smoke_requests
        ]

    with (
        _booted_app(
            _patched_source(fixture_id, fixture.bundle.files["app.py"]),
            tmp_path / "after",
            _free_port(),
            canary,
        ) as base_url,
        httpx.Client(base_url=base_url, timeout=10) as client,
    ):
        response = client.request(attack.method, attack.path, params=attack.query)
        after = [
            client.request(request.method, request.path, params=request.query).text
            for request in fixture.spec.smoke_requests
        ]

    assert response.status_code == 200
    assert response.json() == []
    assert canary not in response.text
    assert after == before


@pytest.mark.parametrize("fixture_id", SQLI_FIXTURES)
def test_the_sqli_fixture_is_reported_as_a_sql_injection_sink(fixture_id: str) -> None:
    fixture = load_fixture(FIXTURES_ROOT / fixture_id)

    sinks = find_sqli_sinks("app.py", ast.parse(fixture.bundle.files["app.py"]))

    assert sinks
    assert all(sink.vuln_class == "sqli" for sink in sinks)
