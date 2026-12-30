"""The boot script starts any supported FastAPI app behind a health route."""

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType

import httpx
import pytest
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from raksa_core.sandbox import _raksa_boot as boot

BOOT_SCRIPT = Path(__file__).resolve().parents[3] / "raksa_core" / "sandbox" / "_raksa_boot.py"

HEALTH_URL = "/__raksa_health"
"""The path of the shared contract, written out: the constant must not move."""

APP_SOURCE = """
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()


@app.middleware("http")
async def require_token(request: Request, call_next):
    if request.headers.get("authorization") != "Bearer secret":
        return JSONResponse({"detail": "unauthorized"}, status_code=401)
    return await call_next(request)


@app.get("/items")
def items():
    return {"items": []}
"""

FAILING_SOURCE = """
from contextlib import asynccontextmanager

from fastapi import FastAPI


@asynccontextmanager
async def lifespan(app):
    raise RuntimeError("database is locked")
    yield


app = FastAPI(lifespan=lifespan)
"""

BROKEN_SOURCE = """
raise ValueError("the target cannot be imported")
"""


def _module(name: str, **attributes: object) -> ModuleType:
    """A module that holds the given attributes."""
    module = ModuleType(name)
    for attribute, value in attributes.items():
        setattr(module, attribute, value)
    return module


def _run_boot(
    root: Path,
    entry: str | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run the boot script on a target and wait for it to stop."""
    arguments = [sys.executable, str(BOOT_SCRIPT)]
    if entry is not None:
        arguments.append(entry)
    return subprocess.run(  # noqa: S603
        arguments,
        cwd=root,
        env={**os.environ, **(env or {})},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _failure_line(output: str) -> dict[str, str]:
    """The JSON line the boot script prints when the target does not boot."""
    lines = [line for line in output.splitlines() if line.strip()]
    assert len(lines) == 1, output
    payload = json.loads(lines[0])
    assert isinstance(payload, dict)
    return payload


def _free_port() -> int:
    """A port nobody listens on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_for_health(port: int) -> httpx.Response:
    """The answer of the health route, once the target answers it."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            return httpx.get(f"http://127.0.0.1:{port}{HEALTH_URL}", timeout=5)
        except httpx.HTTPError:
            time.sleep(0.2)
    pytest.fail("the target never answered the health route")


def test_a_bare_router_is_mounted_and_serves_its_routes() -> None:
    router = APIRouter()

    @router.get("/items")
    def items() -> dict[str, list[str]]:
        return {"items": []}

    app = boot.find_app(_module("bare_router", router=router))
    with TestClient(boot.BootApp(app)) as client:
        assert client.get("/items").json() == {"items": []}
        assert client.get(HEALTH_URL).status_code == 200


def test_the_health_route_answers_when_every_route_of_the_target_needs_auth() -> None:
    app = FastAPI()

    @app.middleware("http")
    async def require_token(request: Request, call_next):  # type: ignore[no-untyped-def]
        if request.headers.get("authorization") != "Bearer secret":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        return await call_next(request)

    @app.get("/items")
    def items() -> dict[str, list[str]]:
        return {"items": []}

    with TestClient(boot.BootApp(app)) as client:
        assert client.get("/items").status_code == 401
        assert client.get("/items", headers={"authorization": "Bearer secret"}).status_code == 200
        health = client.get(HEALTH_URL)
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}


def test_a_catch_all_route_of_the_target_cannot_shadow_the_health_route() -> None:
    app = FastAPI()

    @app.get("/{path:path}")
    def catch_all(path: str) -> dict[str, str]:
        return {"path": path}

    with TestClient(boot.BootApp(app)) as client:
        health = client.get(HEALTH_URL)
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}
        assert client.get("/other").json() == {"path": "other"}


def test_an_app_factory_builds_the_app() -> None:
    def create_app() -> FastAPI:
        app = FastAPI()

        @app.get("/items")
        def items() -> dict[str, list[str]]:
            return {"items": []}

        return app

    app = boot.find_app(_module("factory", create_app=create_app))
    with TestClient(boot.BootApp(app)) as client:
        assert client.get("/items").status_code == 200
        assert client.get(HEALTH_URL).status_code == 200


def test_an_app_factory_is_found_by_its_return_annotation() -> None:
    def build() -> FastAPI:
        app = FastAPI()

        @app.get("/items")
        def items() -> dict[str, list[str]]:
            return {"items": []}

        return app

    app = boot.find_app(_module("annotated", build=build))
    with TestClient(boot.BootApp(app)) as client:
        assert client.get("/items").status_code == 200


def test_the_lifespan_of_the_target_runs() -> None:
    events: list[str] = []

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        events.append("startup")
        yield
        events.append("shutdown")

    with TestClient(boot.BootApp(FastAPI(lifespan=lifespan))) as client:
        client.get(HEALTH_URL)
    assert events == ["startup", "shutdown"]


def test_a_failing_startup_is_reported_as_a_boot_failure() -> None:
    fail = True

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if fail:
            raise RuntimeError("database is locked")
        yield

    wrapper = boot.BootApp(FastAPI(lifespan=lifespan))
    with pytest.raises(RuntimeError, match="database is locked"), TestClient(wrapper) as client:
        client.get(HEALTH_URL)
    assert wrapper.failure is not None
    assert wrapper.failure.error == "RuntimeError"
    assert wrapper.failure.message == "database is locked"


def test_an_import_error_is_reported_as_a_boot_failure(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text(BROKEN_SOURCE, encoding="utf-8")
    with pytest.raises(boot.BootError) as failure:
        boot.import_entry("broken", tmp_path)
    assert failure.value.error == "ValueError"
    assert failure.value.message == "the target cannot be imported"


def test_a_module_without_an_app_is_reported_as_a_boot_failure() -> None:
    with pytest.raises(boot.BootError, match="holds no FastAPI instance"):
        boot.find_app(_module("empty"))


def test_the_seed_runs_before_the_first_request(tmp_path: Path) -> None:
    marker = tmp_path / "seeded.txt"
    (tmp_path / "seed.py").write_text(
        "from pathlib import Path\n"
        "\n"
        "\n"
        "def seed() -> None:\n"
        f"    Path({str(marker)!r}).write_text('yes')\n",
        encoding="utf-8",
    )
    wrapper = boot.BootApp(FastAPI(), boot.load_seed(tmp_path))
    with TestClient(wrapper) as client:
        assert client.get(HEALTH_URL).status_code == 200
    assert marker.read_text(encoding="utf-8") == "yes"


def test_a_seed_that_guards_its_work_with_main_runs_as_a_script(tmp_path: Path) -> None:
    marker = tmp_path / "seeded.txt"
    (tmp_path / "seed.py").write_text(
        "from pathlib import Path\n"
        "\n"
        "\n"
        "def populate() -> None:\n"
        f"    Path({str(marker)!r}).write_text('yes')\n"
        "\n"
        "\n"
        'if __name__ == "__main__":\n'
        "    populate()\n",
        encoding="utf-8",
    )
    wrapper = boot.BootApp(FastAPI(), boot.load_seed(tmp_path))
    with TestClient(wrapper) as client:
        assert client.get(HEALTH_URL).status_code == 200
    assert marker.read_text(encoding="utf-8") == "yes"


def test_a_seed_that_calls_asyncio_run_works(tmp_path: Path) -> None:
    marker = tmp_path / "seeded.txt"
    (tmp_path / "seed.py").write_text(
        "import asyncio\n"
        "from pathlib import Path\n"
        "\n"
        "\n"
        "async def populate() -> None:\n"
        f"    Path({str(marker)!r}).write_text('yes')\n"
        "\n"
        "\n"
        "def main() -> None:\n"
        "    asyncio.run(populate())\n",
        encoding="utf-8",
    )
    wrapper = boot.BootApp(FastAPI(), boot.load_seed(tmp_path))
    with TestClient(wrapper) as client:
        assert client.get(HEALTH_URL).status_code == 200
    assert marker.read_text(encoding="utf-8") == "yes"


def test_a_seed_that_fails_at_module_level_keeps_the_exception_type(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    (tmp_path / "seed.py").write_text('raise ValueError("bad seed")\n', encoding="utf-8")
    result = _run_boot(tmp_path, "app")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {"error": "ValueError", "message": "bad seed"}


def test_a_seed_that_fails_in_its_function_keeps_the_exception_type(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    (tmp_path / "seed.py").write_text(
        'def seed() -> None:\n    raise ValueError("bad seed")\n',
        encoding="utf-8",
    )
    result = _run_boot(tmp_path, "app")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {"error": "ValueError", "message": "bad seed"}


def test_a_target_that_stops_itself_is_a_boot_failure(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'import sys\n\nsys.exit("config missing")\n',
        encoding="utf-8",
    )
    result = _run_boot(tmp_path, "app")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {"error": "SystemExit", "message": "config missing"}


def test_a_target_that_exits_with_zero_is_still_a_boot_failure(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import sys\n\nsys.exit(0)\n", encoding="utf-8")
    result = _run_boot(tmp_path, "app")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {
        "error": "SystemExit",
        "message": "the target exited with the code 0",
    }


def test_a_target_that_exits_without_a_code_still_says_something(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import sys\n\nsys.exit()\n", encoding="utf-8")
    result = _run_boot(tmp_path, "app")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {
        "error": "SystemExit",
        "message": "the target exited without a code",
    }


def test_an_exception_without_a_message_still_says_something(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("raise RuntimeError\n", encoding="utf-8")
    result = _run_boot(tmp_path, "app")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {"error": "RuntimeError", "message": "(no message)"}


def test_an_entry_that_starts_in_the_root_of_the_target_boots(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(FAILING_SOURCE, encoding="utf-8")
    result = _run_boot(tmp_path, "./app.py")
    assert result.returncode != 0
    assert _failure_line(result.stdout)["error"] == "RuntimeError"


def test_an_entry_that_leaves_the_root_of_the_target_is_refused(tmp_path: Path) -> None:
    result = _run_boot(tmp_path, "../outside.py")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {
        "error": "BootError",
        "message": "the entry '../outside.py' leaves the root of the target",
    }


def test_a_failing_startup_prints_one_json_line_and_exits_non_zero(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(FAILING_SOURCE, encoding="utf-8")
    result = _run_boot(tmp_path, "app")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {
        "error": "RuntimeError",
        "message": "database is locked",
    }


def test_an_import_error_prints_one_json_line_and_exits_non_zero(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text(BROKEN_SOURCE, encoding="utf-8")
    result = _run_boot(tmp_path, "broken")
    assert result.returncode != 0
    assert _failure_line(result.stdout) == {
        "error": "ValueError",
        "message": "the target cannot be imported",
    }


def test_the_entry_module_can_come_from_the_environment(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text(BROKEN_SOURCE, encoding="utf-8")
    result = _run_boot(tmp_path, env={boot.ENTRY_ENV: "broken"})
    assert result.returncode != 0
    assert _failure_line(result.stdout)["error"] == "ValueError"


def test_a_missing_entry_module_prints_one_json_line_and_exits_non_zero(
    tmp_path: Path,
) -> None:
    result = _run_boot(tmp_path)
    assert result.returncode != 0
    assert _failure_line(result.stdout)["error"] == "BootError"


def test_a_booted_target_answers_the_health_route_behind_its_auth_middleware(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    port = _free_port()
    environment = {**os.environ, boot.PORT_ENV: str(port)}
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, str(BOOT_SCRIPT), "app"],
        cwd=tmp_path,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        health = _wait_for_health(port)
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}
        blocked = httpx.get(f"http://127.0.0.1:{port}/items", timeout=5)
        assert blocked.status_code == 401
    finally:
        process.terminate()
        process.wait(timeout=60)


def _notes_db(path: Path) -> None:
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, tenant_id TEXT, body TEXT)")
        connection.executemany(
            "INSERT INTO notes VALUES (?, ?, ?)",
            [(1, "tenant-a", "note a"), (2, "tenant-b", "note b")],
        )


def _note_body(path: Path, note_id: int) -> str:
    with sqlite3.connect(path) as connection:
        row = connection.execute("SELECT body FROM notes WHERE id = ?", (note_id,)).fetchone()
    assert row is not None
    return str(row[0])


SQLITE_SEED = boot.SqliteSeed(
    path="notes.db",
    table="notes",
    column="body",
    row=(("tenant_id", "tenant-b"),),
)
SQLITE_CANARY = "0123456789abcdef0123456789abcdef"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write to a read-only directory")
def test_a_read_only_target_runs_from_a_writable_copy(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("app = 1\n", encoding="utf-8")
    os.chmod(target / "app.py", 0o444)
    os.chmod(target, 0o555)  # noqa: S103
    try:
        copied = boot.writable_root(target)
    finally:
        os.chmod(target, 0o755)  # noqa: S103
    try:
        assert copied != target
        assert (copied / "app.py").read_text(encoding="utf-8") == "app = 1\n"
        assert (copied / "app.py").stat().st_mode & 0o222 == 0
        assert os.access(copied, os.W_OK)
        (copied / "server_secret.txt").write_text("secret", encoding="utf-8")
        assert not (target / "server_secret.txt").exists()
    finally:
        shutil.rmtree(copied, ignore_errors=True)


def test_a_writable_target_is_used_as_it_is(tmp_path: Path) -> None:
    assert boot.writable_root(tmp_path) == tmp_path


def test_planting_the_sqlite_canary_updates_only_the_named_row(tmp_path: Path) -> None:
    database = tmp_path / "notes.db"
    _notes_db(database)

    boot.plant_sqlite(SQLITE_SEED, tmp_path, SQLITE_CANARY)

    assert _note_body(database, 2) == SQLITE_CANARY
    assert _note_body(database, 1) == "note a"


def test_planting_the_sqlite_canary_binds_the_row_values(tmp_path: Path) -> None:
    database = tmp_path / "notes.db"
    _notes_db(database)
    injected = boot.SqliteSeed(
        path="notes.db",
        table="notes",
        column="body",
        row=(("tenant_id", "tenant-b' OR '1'='1"),),
    )

    with pytest.raises(boot.BootError) as error:
        boot.plant_sqlite(injected, tmp_path, SQLITE_CANARY)

    assert error.value.error == "SqliteSeedError"
    assert "matched 0 rows" in error.value.message
    assert _note_body(database, 1) == "note a"
    assert _note_body(database, 2) == "note b"


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("table", "missing", "no such table"),
        ("column", "missing", "no such column"),
    ],
)
def test_a_wrong_sqlite_table_or_column_is_a_clear_boot_error(
    tmp_path: Path, field: str, value: str, expected: str
) -> None:
    database = tmp_path / "notes.db"
    _notes_db(database)
    broken = boot.SqliteSeed(
        path=SQLITE_SEED.path,
        table=value if field == "table" else SQLITE_SEED.table,
        column=value if field == "column" else SQLITE_SEED.column,
        row=SQLITE_SEED.row,
    )

    with pytest.raises(boot.BootError) as error:
        boot.plant_sqlite(broken, tmp_path, SQLITE_CANARY)

    assert error.value.error == "SqliteSeedError"
    assert expected in error.value.message
    assert SQLITE_CANARY not in error.value.message


@pytest.mark.parametrize("path", ["../outside.db", "/var/notes.db"])
def test_a_sqlite_seed_path_that_leaves_the_sandbox_is_a_boot_error(
    tmp_path: Path, path: str
) -> None:
    escaping = boot.SqliteSeed(
        path=path,
        table=SQLITE_SEED.table,
        column=SQLITE_SEED.column,
        row=SQLITE_SEED.row,
    )

    with pytest.raises(boot.BootError) as error:
        boot.plant_sqlite(escaping, tmp_path, SQLITE_CANARY)

    assert error.value.error == "SqliteSeedError"
    assert "leaves" in error.value.message
