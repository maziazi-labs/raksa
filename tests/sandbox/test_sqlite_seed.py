"""The sqlite seed of raksa.yaml plants the canary in a row of another tenant.

The application never names a Raksa variable and never keeps its records in a
module-level store: it stores its data in SQLite like an ordinary service. The
sandbox boots it, waits for its schema, writes the canary into the row named by
``raksa.yaml`` with a bound parameter, and an IDOR reads it back. A wrong table
or column stops the boot with a clear configuration error, never a pass.
"""

from __future__ import annotations

import contextlib
import json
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

from raksa_core.loader import load_target

BOOT_SCRIPT = Path(__file__).resolve().parents[2] / "raksa_core" / "sandbox" / "_raksa_boot.py"
HEALTH_URL = "/__raksa_health"
CANARY_ENV = "RAKSA_CANARY_SQLITE_SECRET"

APP_SOURCE = """\
import sqlite3
from contextlib import asynccontextmanager, closing
from pathlib import Path

from fastapi import FastAPI

DB_PATH = Path("notes.db")


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


@asynccontextmanager
async def lifespan(_app: FastAPI):
    DB_PATH.unlink(missing_ok=True)
    with closing(_connect()) as connection:
        connection.executescript(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, body TEXT NOT NULL);"
        )
        connection.executemany(
            "INSERT INTO notes (id, owner, body) VALUES (?, ?, ?)",
            [(1, "alice", "alice note"), (2, "bob", "bob note")],
        )
        connection.commit()
    yield


app = FastAPI(lifespan=lifespan)


@app.get("/notes/{note_id}")
def read_note(note_id: int) -> dict[str, str | None]:
    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT body FROM notes WHERE id = ?", (note_id,)
        ).fetchone()
    return {"body": row["body"] if row else None}
"""

SEED_YAML = """\
sqlite_seed:
  path: notes.db
  table: {table}
  column: {column}
  row:
    owner: bob
"""


def _free_port() -> int:
    """A port nobody listens on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _target(tmp_path: Path, table: str = "notes", column: str = "body") -> Path:
    """A target directory whose raksa.yaml names a sqlite row of another tenant."""
    root = tmp_path / "target"
    root.mkdir(parents=True)
    (root / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    (root / "raksa.yaml").write_text(SEED_YAML.format(table=table, column=column), encoding="utf-8")
    return root


def _materialize(root: Path, directory: Path) -> None:
    """Write the files of the loaded bundle the way a sandbox mounts them."""
    bundle = load_target(root)
    directory.mkdir(parents=True, exist_ok=True)
    for name, content in bundle.files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _env(directory: Path, port: int, canary: str) -> dict[str, str]:
    return {
        **os.environ,
        "RAKSA_ENTRY": "app.py",
        "RAKSA_HOST": "127.0.0.1",
        "RAKSA_PORT": str(port),
        CANARY_ENV: canary,
        "PYTHONPATH": str(directory),
    }


def _wait_for_health(port: int, log: Path) -> None:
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
def _booted(root: Path, directory: Path, port: int, canary: str) -> Iterator[str]:
    """Boot the loader-produced bundle with the harness boot script."""
    _materialize(root, directory)
    log = directory / "boot.log"
    with log.open("w", encoding="utf-8") as stream:
        process = subprocess.Popen(  # noqa: S603
            [sys.executable, str(BOOT_SCRIPT), "app.py"],
            cwd=directory,
            env=_env(directory, port, canary),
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


def test_the_sqlite_seed_lets_an_idor_read_the_planted_canary(tmp_path: Path) -> None:
    canary = secrets.token_hex(16)

    with (
        _booted(_target(tmp_path), tmp_path / "run", _free_port(), canary) as base_url,
        httpx.Client(base_url=base_url, timeout=10) as client,
    ):
        stolen = client.get("/notes/2")
        own = client.get("/notes/1")

    assert "RAKSA" not in APP_SOURCE
    assert stolen.status_code == 200
    assert stolen.json() == {"body": canary}
    assert canary in stolen.text
    assert own.status_code == 200
    assert own.json() == {"body": "alice note"}
    assert canary not in own.text


@pytest.mark.parametrize(
    ("table", "column", "expected"),
    [
        ("missing_notes", "body", "no such table"),
        ("notes", "missing_column", "no such column"),
    ],
)
def test_a_wrong_sqlite_table_or_column_stops_the_boot_with_a_clear_error(
    tmp_path: Path, table: str, column: str, expected: str
) -> None:
    canary = secrets.token_hex(16)
    directory = tmp_path / "run"
    _materialize(_target(tmp_path, table=table, column=column), directory)
    port = _free_port()
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(BOOT_SCRIPT), "app.py"],
        cwd=directory,
        env=_env(directory, port, canary),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert result.returncode != 0
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 1, result.stdout
    failure = json.loads(lines[0])
    assert failure["error"] == "SqliteSeedError"
    assert expected in failure["message"]
    assert canary not in result.stdout
