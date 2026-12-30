"""Boot the target inside the sandbox and serve the health route of the harness.

The rules (from the issue):

* the entry module is imported, and the app is found in it: a ``FastAPI``
  instance, an app factory, or a bare ``APIRouter`` that is mounted;
* ``/__raksa_health`` is answered by an outer ASGI wrapper and never by the
  target: a catch-all route of the target can shadow the route of the
  harness, and the middleware of the target can refuse every request it sees;
* every other scope, the ``lifespan`` included, is passed through unchanged;
* a read-only bundle is copied to a writable directory; the copy's source
  files are mode 0444 so they cannot be opened for writing in place, while
  its directories are writable so a target can create files next to them,
  and the read-only original is never touched;
* ``seed.py``, when the target has one, runs before the first request;
* a failure prints one JSON line with the exception type and a short message,
  and the process exits with a non-zero code.

The script runs inside the sandbox, where ``raksa_core`` does not exist: it
imports the standard library and the packages the sandbox image provides, and
nothing else.
"""

from __future__ import annotations

import ast
import asyncio
import importlib
import importlib.util
import inspect
import json
import os
import re
import runpy
import shutil
import sqlite3
import sys
import tempfile
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Final

import uvicorn
from fastapi import APIRouter, FastAPI
from starlette.types import ASGIApp, Message, Receive, Scope, Send

HEALTH_PATH: Final = "/__raksa_health"
"""The one path the harness owns. The target never answers it."""

SEED_FILENAME: Final = "seed.py"
"""The seed of the target, when it has one."""

APP_ROOT: Final = Path("/app")
"""Where a sandbox mounts the bundle. The working directory is ``/tmp``."""

WORK_ROOT_PREFIX: Final = "raksa-app-"
"""The prefix of the writable copy of a read-only bundle."""

SQLITE_SEED_FILENAME: Final = ".raksa_sqlite.json"
"""The validated sqlite seed next to the entry file, written by the loader."""

SQLITE_CANARY_ENV: Final = "RAKSA_CANARY_SQLITE_SECRET"
"""The environment variable that carries the sqlite canary into the sandbox."""

SQLITE_ERROR: Final = "SqliteSeedError"
"""The error type of a wrong or unusable sqlite seed."""

_IDENTIFIER: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
"""A table, column or row field name: never a fragment of SQL."""

ENTRY_ENV: Final = "RAKSA_ENTRY"
"""The entry module, when it is not given as an argument."""

HOST_ENV: Final = "RAKSA_HOST"
PORT_ENV: Final = "RAKSA_PORT"
"""The address the harness reaches the target on."""

DEFAULT_HOST: Final = "127.0.0.1"
DEFAULT_PORT: Final = 8000

EXIT_BOOT_FAILURE: Final = 1
"""The exit code of a target that did not boot."""

MESSAGE_LIMIT: Final = 200
"""How much of an exception message reaches the report."""

APP_NAMES: Final = ("app", "application", "api")
"""The names an app instance usually has."""

ROUTER_NAMES: Final = ("router", "api_router")
"""The names a router usually has."""

FACTORY_NAMES: Final = (
    "create_app",
    "make_app",
    "build_app",
    "get_app",
    "app_factory",
    "create_application",
    "make_application",
    "build_application",
    "get_application",
    "application_factory",
)
"""The names an app factory usually has."""

SEED_NAMES: Final = ("seed", "main")
"""The names the seed of the target usually has."""


@dataclass(frozen=True, slots=True)
class SqliteSeed:
    """The sqlite row named by ``raksa.yaml``, as the loader wrote it."""

    path: str
    table: str
    column: str
    row: tuple[tuple[str, str], ...]


class BootError(Exception):
    """The target did not boot.

    The exception type and the message are what the harness reads: they say
    what went wrong without the traceback of the target.
    """

    def __init__(self, error: str, message: str) -> None:
        super().__init__(message)
        self.error = error
        self.message = message

    def as_json(self) -> str:
        """The one JSON line the harness reads."""
        return json.dumps({"error": self.error, "message": self.message})


def failure_of(exc: BaseException) -> BootError:
    """The boot failure an exception means.

    A boot error keeps the type and the message it was built with: the
    harness reads the type of the exception of the target, not the type of
    the error of the boot script. A target that stops itself with
    ``sys.exit()`` is a boot failure too, and never a success.
    """
    if isinstance(exc, BootError):
        return exc
    if isinstance(exc, SystemExit):
        if exc.code is None:
            return BootError("SystemExit", "the target exited without a code")
        if isinstance(exc.code, int):
            return BootError("SystemExit", f"the target exited with the code {exc.code}")
        return BootError("SystemExit", short_message(str(exc.code)))
    return BootError(type(exc).__name__, short_message(str(exc)))


def load_sqlite_seed(module: ModuleType) -> SqliteSeed | None:
    """Read the sqlite seed that sits next to the entry module, when there is one."""
    file = getattr(module, "__file__", None)
    if not file:
        return None
    path = Path(file).resolve().parent / SQLITE_SEED_FILENAME
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise BootError(SQLITE_ERROR, "the sqlite seed file cannot be read") from None
    return _parse_sqlite_seed(raw)


def _parse_sqlite_seed(raw: Any) -> SqliteSeed:
    """Validate the sqlite seed before it reaches SQL."""
    if not isinstance(raw, dict) or set(raw) != {"path", "table", "column", "row"}:
        raise BootError(SQLITE_ERROR, "the sqlite seed must name path, table, column and row")
    path, table, column, row = raw["path"], raw["table"], raw["column"], raw["row"]
    if not isinstance(path, str) or not _valid_path(path):
        raise BootError(SQLITE_ERROR, "the sqlite seed path must stay inside the sandbox")
    if not isinstance(table, str) or not _IDENTIFIER.fullmatch(table):
        raise BootError(SQLITE_ERROR, "the sqlite seed table must be an identifier")
    if not isinstance(column, str) or not _IDENTIFIER.fullmatch(column):
        raise BootError(SQLITE_ERROR, "the sqlite seed column must be an identifier")
    if not isinstance(row, dict) or not row:
        raise BootError(SQLITE_ERROR, "the sqlite seed must name the row")
    fields: list[tuple[str, str]] = []
    for name, value in row.items():
        if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name):
            raise BootError(SQLITE_ERROR, "every sqlite seed row field must be an identifier")
        if not isinstance(value, str | int | float | bool) or value is None:
            raise BootError(SQLITE_ERROR, "every sqlite seed row value must be a scalar")
        text = ("true" if value else "false") if isinstance(value, bool) else str(value)
        fields.append((name, text))
    return SqliteSeed(path=path, table=table, column=column, row=tuple(fields))


def _valid_path(path: str) -> bool:
    """Whether the path is relative and stays below the sandbox working directory."""
    if not path or "\x00" in path or "\\" in path:
        return False
    candidate = Path(path)
    if candidate.is_absolute() or not candidate.parts:
        return False
    return ".." not in candidate.parts


def plant_sqlite(seed: SqliteSeed, workdir: Path, canary: str) -> None:
    """Write the sqlite canary into the configured row with bound parameters.

    The table, column and row fields are identifiers and every value, the
    canary included, travels as a bound parameter. A path that leaves the
    sandbox, a missing file, a wrong table or column and a row that does not
    match exactly one row are a clear ``SqliteSeedError``.
    """
    if not _IDENTIFIER.fullmatch(seed.table) or not _IDENTIFIER.fullmatch(seed.column):
        raise BootError(SQLITE_ERROR, "a sqlite seed name is not an identifier")
    if not seed.row or any(not _IDENTIFIER.fullmatch(name) for name, _ in seed.row):
        raise BootError(SQLITE_ERROR, "every sqlite seed row field must be an identifier")
    if not _valid_path(seed.path):
        raise BootError(SQLITE_ERROR, f"the sqlite seed path {seed.path!r} leaves the sandbox")
    root = workdir.resolve()
    target = (root / seed.path).resolve()
    if not target.is_relative_to(root):
        raise BootError(SQLITE_ERROR, f"the sqlite seed path {seed.path!r} leaves the sandbox")
    if not target.is_file():
        raise BootError(SQLITE_ERROR, f"the sqlite seed file {seed.path!r} does not exist")
    if not canary:
        raise BootError(SQLITE_ERROR, f"{SQLITE_CANARY_ENV} is missing or blank")
    placeholders = " AND ".join(f'"{name}" = ?' for name, _ in seed.row)
    # The names are validated identifiers and every value is a bound parameter.
    query = f'UPDATE "{seed.table}" SET "{seed.column}" = ? WHERE {placeholders}'  # noqa: S608  # nosec B608
    values: tuple[str, ...] = (canary, *(value for _, value in seed.row))
    try:
        with closing(sqlite3.connect(target)) as connection:
            updated = connection.execute(query, values).rowcount
            connection.commit()
    except sqlite3.Error as exc:
        raise BootError(SQLITE_ERROR, f"the sqlite seed failed: {exc}") from None
    if updated != 1:
        raise BootError(SQLITE_ERROR, f"the sqlite seed matched {updated} rows, expected 1")


@dataclass(frozen=True, slots=True)
class BootFailure:
    """What stopped the target from booting."""

    error: str
    message: str


class BootApp:
    """The ASGI app the harness serves: the health route outside, the target inside.

    The health route lives here and not in the target: a catch-all route of
    the target would shadow it, and the middleware of the target would refuse
    it. Every other scope, the ``lifespan`` included, goes to the target
    unchanged.
    """

    def __init__(
        self,
        target: ASGIApp,
        seed: Callable[[], Any] | None = None,
        *,
        sqlite_seed: SqliteSeed | None = None,
        workdir: Path | None = None,
    ) -> None:
        self.target = target
        self.failure: BootFailure | None = None
        self._seed = seed
        self._sqlite_seed = sqlite_seed
        self._workdir = workdir or Path.cwd()
        self._seeded = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(scope, receive, send)
            return
        if scope["type"] == "http" and scope.get("path") == HEALTH_PATH:
            await self._health(send)
            return
        await self.target(scope, receive, send)

    async def _health(self, send: Send) -> None:
        """Answer the health route without ever reaching the target."""
        body = b'{"status": "ok"}'
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _lifespan(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pass the lifespan of the target through, and run the seed before it ends.

        The seed runs after the startup handlers of the target, so the rows it
        writes land in a schema that exists, and before the target answers
        any request, so a probe never sees an unseeded database.
        """

        async def forward(message: Message) -> None:
            if message.get("type") == "lifespan.startup.complete" and not self._seeded:
                self._seeded = True
                await self._run_seed()
            await send(message)

        try:
            await self.target(scope, receive, forward)
        except (Exception, SystemExit) as exc:
            failure = failure_of(exc)
            self.failure = self.failure or BootFailure(failure.error, failure.message)
            raise

    async def _run_seed(self) -> None:
        """Run the seed of the target, when it has one.

        The seed is called in a thread of its own: a seed that calls
        ``asyncio.run()`` needs a thread where no event loop runs. A seed that
        is a coroutine is awaited in the loop of the target, so it shares the
        database of the app.
        """
        if self._seed is not None:
            result = await asyncio.to_thread(self._seed)
            if inspect.isawaitable(result):
                await result
        if self._sqlite_seed is not None:
            canary = os.environ.get(SQLITE_CANARY_ENV, "")
            await asyncio.to_thread(plant_sqlite, self._sqlite_seed, self._workdir, canary)


def short_message(message: str) -> str:
    """A message short enough for a report, and on one line."""
    text = " ".join(message.split())
    if not text:
        return "(no message)"
    if len(text) > MESSAGE_LIMIT:
        text = text[:MESSAGE_LIMIT] + "..."
    return text


def module_name(entry: str) -> str:
    """The dotted module path of the entry.

    The entry is the path of the entry file relative to the root of the target
    (``app/main.py``) or the module path of the entry (``app.main``). A path
    that starts in the root of the target, such as ``./app/main.py``, names
    the same module. A path that leaves the root of the target names none.
    """
    parts = [part for part in entry.strip().replace("\\", "/").split("/") if part]
    parts = [part for part in parts if part != "."]
    if not parts:
        raise BootError("BootError", "the entry module is empty")
    if ".." in parts:
        raise BootError("BootError", f"the entry {entry!r} leaves the root of the target")
    if parts[-1].endswith(".py"):
        parts[-1] = parts[-1][: -len(".py")]
    if not parts[-1]:
        raise BootError("BootError", f"the entry {entry!r} names no module")
    return ".".join(parts)


def import_entry(entry: str, root: Path) -> ModuleType:
    """Import the entry module of the target.

    The root of the target is the working directory of the process, and it
    goes on the import path first: the sandbox starts the script from another
    directory, and Python puts the directory of the script there, not the
    directory of the target.
    """
    name = module_name(entry)
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    try:
        return importlib.import_module(name)
    except (Exception, SystemExit) as exc:
        raise failure_of(exc) from exc


def find_app(module: ModuleType) -> FastAPI:
    """The app of the entry module.

    An instance wins, then an app factory, then a bare router that is mounted
    into a new app.
    """
    instance = _instance(module, FastAPI, APP_NAMES)
    if instance is not None:
        return instance
    factory = _factory(module)
    if factory is not None:
        return factory
    router = _instance(module, APIRouter, ROUTER_NAMES)
    if router is not None:
        return mount_router(router)
    raise BootError(
        "BootError",
        f"{module.__name__} holds no FastAPI instance, no app factory and no APIRouter",
    )


def mount_router(router: APIRouter) -> FastAPI:
    """A new app that serves the router of the target."""
    app = FastAPI()
    app.include_router(router)
    return app


def load_seed(root: Path) -> Callable[[], Any] | None:
    """The seed of the target, when it has one."""
    if not (root / SEED_FILENAME).is_file():
        return None
    return lambda: run_seed(root)


def run_seed(root: Path) -> Any:
    """Run ``seed.py`` of the target.

    The file runs as a script when it guards its work with
    ``if __name__ == "__main__":``, and as a module otherwise: the code at the
    top of the file always runs, and a ``seed()`` or a ``main()`` function is
    called after that, when the file has one.
    """
    path = root / SEED_FILENAME
    if guards_with_main(path):
        try:
            runpy.run_path(str(path), run_name="__main__")
        except (Exception, SystemExit) as exc:
            raise failure_of(exc) from exc
        return None
    spec = importlib.util.spec_from_file_location("seed", path)
    if spec is None or spec.loader is None:
        raise BootError("BootError", f"{SEED_FILENAME} cannot be imported")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except (Exception, SystemExit) as exc:
        raise failure_of(exc) from exc
    for name in SEED_NAMES:
        function = getattr(module, name, None)
        if callable(function):
            return function()
    return None


def guards_with_main(path: Path) -> bool:
    """Whether the seed guards its work with ``if __name__ == "__main__":``.

    Such a seed is a script: it runs as one, and the harness does not call a
    function of it a second time.
    """
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
        return False
    return any(isinstance(node, ast.If) and is_main_test(node.test) for node in ast.walk(tree))


def is_main_test(test: ast.expr) -> bool:
    """Whether the test of the if is ``__name__ == "__main__"``."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    if not isinstance(test.left, ast.Name) or test.left.id != "__name__":
        return False
    return any(
        isinstance(comparator, ast.Constant) and comparator.value == "__main__"
        for comparator in test.comparators
    )


def source_root(entry: str, cwd: Path | None = None) -> Path:
    """The directory that holds the entry of the target.

    A sandbox mounts the bundle at ``/app`` and starts the boot script in
    ``/tmp``, so the source is not always in the current directory.
    """
    current = Path.cwd() if cwd is None else cwd
    if _holds_entry(current, entry):
        return current
    if APP_ROOT.is_dir() and _holds_entry(APP_ROOT, entry):
        return APP_ROOT
    return current


def _holds_entry(root: Path, entry: str) -> bool:
    """Whether the entry module is a file below ``root``."""
    try:
        name = module_name(entry)
    except BootError:
        return False
    return root.joinpath(*name.split(".")).with_suffix(".py").is_file()


def writable_root(root: Path) -> Path:
    """The directory the target runs from.

    A sandbox mounts the bundle read-only, so a target that creates a file
    next to its source at start-up (a SQLite database or a secret file) needs
    a writable copy. The copy's source files are mode 0444, so they cannot be
    opened for writing in place; its directories are writable, so the target
    can create files next to them or replace them inside the copy. The
    read-only original is never touched.
    """
    if os.access(root, os.W_OK):
        return root
    copy = Path(tempfile.mkdtemp(prefix=WORK_ROOT_PREFIX))
    try:
        for source in sorted(root.rglob("*")):
            target = copy / source.relative_to(root)
            if source.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, 0o755)  # noqa: S103  # nosec B103
            elif source.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
                os.chmod(target, 0o444)
    except BaseException:
        shutil.rmtree(copy, ignore_errors=True)
        raise
    return copy


def boot(entry: str, root: Path) -> BootApp:
    """Import the target and wrap it in the app the harness serves."""
    module = import_entry(entry, root)
    return BootApp(
        find_app(module),
        load_seed(root),
        sqlite_seed=load_sqlite_seed(module),
        workdir=root,
    )


def serve(app: BootApp, host: str, port: int) -> None:
    """Serve the target until the process is stopped.

    The lifespan of the target runs first: a target that cannot start is a
    boot failure, not a server that answers every request with an error.
    """
    config = uvicorn.Config(app=app, host=host, port=port, lifespan="on", log_level="warning")
    server = uvicorn.Server(config)
    code = 0
    try:
        server.run()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    if app.failure is not None:
        raise BootError(app.failure.error, app.failure.message)
    if code != 0:
        raise BootError("BootError", f"the server stopped with the exit code {code}")


def main(argv: Sequence[str] | None = None) -> int:
    """Boot the target and serve it. Returns the exit code of the process.

    Every failure ends the same way: one JSON line with the exception type
    and a short message, and a non-zero exit code. A failure the boot script
    did not expect is reported the same way, so the harness never has to read
    a traceback to know what went wrong.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        entry = arguments[0] if arguments else os.environ.get(ENTRY_ENV, "")
        if not entry:
            raise BootError(
                "BootError",
                f"the entry module is missing: pass it as an argument or in {ENTRY_ENV}",
            )
        root = writable_root(source_root(entry))
        os.chdir(root)
        app = boot(entry, root)
        serve(app, _host(), _port())
    except (Exception, SystemExit) as exc:
        failure = failure_of(exc)
        print(failure.as_json(), flush=True)
        return EXIT_BOOT_FAILURE
    return 0


def _host() -> str:
    """The address the harness reaches the target on."""
    return os.environ.get(HOST_ENV, DEFAULT_HOST)


def _port() -> int:
    """The port the harness reaches the target on."""
    value = os.environ.get(PORT_ENV, "")
    if not value:
        return DEFAULT_PORT
    try:
        return int(value)
    except ValueError:
        raise BootError("BootError", f"{PORT_ENV} is {value!r}, not a port number") from None


def _instance[Kind](module: ModuleType, kind: type[Kind], names: Sequence[str]) -> Kind | None:
    """The attribute of the module that is an instance of ``kind``.

    A conventional name wins over the first name by alphabet, so the same
    target always boots the same way.
    """
    candidates: dict[str, Kind] = {}
    for name, value in vars(module).items():
        if isinstance(value, kind):
            candidates[name] = value
    for name in names:
        if name in candidates:
            return candidates[name]
    for name in sorted(candidates):
        return candidates[name]
    return None


def _factory(module: ModuleType) -> FastAPI | None:
    """The app the module builds, when it has a factory.

    A factory is a public function of the module that needs no argument and
    whose name says it builds an app, or whose return annotation says it
    returns a ``FastAPI``. Nothing else is called: a function that writes to
    a database is not a factory, and calling it would run code the target
    never asked to run.
    """
    failure: BootError | None = None
    for candidate in _factory_candidates(module):
        try:
            built = candidate()
        except Exception as exc:
            failure = failure or BootError(type(exc).__name__, short_message(str(exc)))
            continue
        if isinstance(built, FastAPI):
            return built
    if failure is not None:
        raise failure
    return None


def _factory_candidates(module: ModuleType) -> list[Callable[[], Any]]:
    """The functions of the module that can be an app factory.

    The conventional names come first, so the factory of a target is the one
    the target means, not the first function that happens to build an app.
    """
    named: dict[str, Callable[[], Any]] = {}
    annotated: list[Callable[[], Any]] = []
    for name, value in sorted(vars(module).items()):
        if name.startswith("_") or not inspect.isfunction(value):
            continue
        if not _takes_no_argument(value):
            continue
        if name in FACTORY_NAMES:
            named[name] = value
        elif _returns_fastapi(value):
            annotated.append(value)
    ordered = [named[name] for name in FACTORY_NAMES if name in named]
    ordered.extend(annotated)
    return ordered


def _takes_no_argument(function: Callable[..., Any]) -> bool:
    """Whether the function can be called without an argument."""
    try:
        signature = inspect.signature(function)
    except (TypeError, ValueError):
        return False
    for parameter in signature.parameters.values():
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            continue
        if parameter.default is parameter.empty:
            return False
    return True


def _returns_fastapi(function: Callable[..., Any]) -> bool:
    """Whether the annotation of the function says that it returns a FastAPI."""
    try:
        annotation = inspect.signature(function).return_annotation
    except (TypeError, ValueError):
        return False
    if annotation is inspect.Signature.empty:
        return False
    if isinstance(annotation, str):
        return "FastAPI" in annotation
    return getattr(annotation, "__name__", "") == "FastAPI"


if __name__ == "__main__":
    raise SystemExit(main())
