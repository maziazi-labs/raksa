"""The five Daytona calls the runner needs, and the SDK behind them.

The runner sees only the `DaytonaFactory` protocol, so its tests need neither
the SDK nor a network. `DaytonaV0Factory` is the only runtime module that
imports ``daytona`` (`daytona_template.py` builds the snapshot, and a scan never
runs it).

The errors of the SDK stay in this module. Their text can quote a request or an
answer, so a caller gets only the action, the type of the error and the HTTP
status, without a chain back to the original.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final, Protocol

from raksa_core.settings import Settings

if TYPE_CHECKING:
    from daytona import DaytonaV0Client
    from daytona.v0 import Sandbox

CREATE_TIMEOUT: Final = 60.0
"""How long a sandbox may take to start, in seconds."""

UPLOAD_TIMEOUT: Final = 30
"""How long one upload may take, in seconds."""

REQUEST_TIMEOUT: Final = 15.0
"""How long the deletion or the listing of sandboxes may take, in seconds."""


class DaytonaCallError(RuntimeError):
    """A call to Daytona failed. The message holds no text of the SDK."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        """The HTTP status of the answer, when Daytona gave one."""


class SnapshotMissingError(DaytonaCallError):
    """The account does not hold the snapshot the sandbox starts from."""


@dataclass(frozen=True, slots=True)
class SandboxSpec:
    """What the runner asks for when it creates a sandbox."""

    snapshot: str
    labels: Mapping[str, str]
    auto_stop_interval: int
    """After how many idle minutes Daytona stops the sandbox."""

    network_block_all: bool = True
    ephemeral: bool = True
    """Daytona deletes an ephemeral sandbox as soon as it stops."""


@dataclass(frozen=True, slots=True)
class SandboxRef:
    """One sandbox of the account."""

    id: str
    created_at: datetime | None
    """When the sandbox was created, or ``None`` when Daytona did not say."""


@dataclass(frozen=True, slots=True)
class ExecResult:
    """The end of one command."""

    exit_code: int
    output: str


class DaytonaFactory(Protocol):
    """The calls of the runner. All of them block, and any of them can raise."""

    def create(self, spec: SandboxSpec) -> str:
        """Start a sandbox and return its id."""
        ...

    def exec(self, sandbox_id: str, command: str, timeout: int) -> ExecResult:
        """Run a shell command as root and wait for its end."""
        ...

    def upload(self, sandbox_id: str, files: Mapping[str, bytes]) -> None:
        """Write files, given as absolute path -> content."""
        ...

    def delete(self, sandbox_id: str) -> None:
        """Ask for the deletion of a sandbox. One that is gone already is no error."""
        ...

    def list(self, labels: Mapping[str, str]) -> Sequence[SandboxRef]:
        """The sandboxes that carry all of these labels."""
        ...


class DaytonaV0Factory:
    """The calls, made with the ``v0`` namespace of the Daytona SDK.

    The credential comes from `Settings`. Without one there is no client: the
    SDK would look for a key in the environment and in ``.env`` on its own.
    """

    def __init__(self, settings: Settings) -> None:
        self._key = settings.daytona_api_key
        self._lock = threading.Lock()
        self._client: DaytonaV0Client | None = None
        self._sandboxes: dict[str, Sandbox] = {}

    def create(self, spec: SandboxSpec) -> str:
        def call() -> str:
            from daytona.v0 import CreateSandboxFromSnapshotParams

            sandbox = self._connect().create(
                CreateSandboxFromSnapshotParams(
                    snapshot=spec.snapshot,
                    labels=dict(spec.labels),
                    network_block_all=spec.network_block_all,
                    ephemeral=spec.ephemeral,
                    auto_stop_interval=spec.auto_stop_interval,
                ),
                timeout=CREATE_TIMEOUT,
            )
            self._sandboxes[sandbox.id] = sandbox
            return sandbox.id

        return _guarded("create the sandbox", call)

    def exec(self, sandbox_id: str, command: str, timeout: int) -> ExecResult:
        def call() -> ExecResult:
            answer = self._sandbox(sandbox_id).process.exec(command, cwd="/", timeout=timeout)
            # A command without an exit code did not end well.
            code = answer.exit_code if isinstance(answer.exit_code, int) else 1
            return ExecResult(exit_code=code, output=answer.result)

        return _guarded("run a command", call)

    def upload(self, sandbox_id: str, files: Mapping[str, bytes]) -> None:
        def call() -> None:
            from daytona.v0 import FileUpload

            self._sandbox(sandbox_id).fs.upload_files(
                [FileUpload(source=content, destination=path) for path, content in files.items()],
                timeout=UPLOAD_TIMEOUT,
            )

        _guarded("upload the files", call)

    def delete(self, sandbox_id: str) -> None:
        def call() -> None:
            from daytona import DaytonaNotFoundError

            with contextlib.suppress(DaytonaNotFoundError):
                self._sandbox(sandbox_id).delete(timeout=REQUEST_TIMEOUT)
            self._sandboxes.pop(sandbox_id, None)

        _guarded("delete the sandbox", call)

    def list(self, labels: Mapping[str, str]) -> Sequence[SandboxRef]:
        def call() -> Sequence[SandboxRef]:
            from daytona.v0 import ListSandboxesQuery

            found = self._connect().list(
                ListSandboxesQuery(labels=dict(labels)), request_timeout=REQUEST_TIMEOUT
            )
            return [SandboxRef(id=item.id, created_at=_moment(item.created_at)) for item in found]

        return _guarded("list the sandboxes", call)

    def _connect(self) -> DaytonaV0Client:
        """The client, built on the first call."""
        key = self._key.get_secret_value()
        if not key:
            raise DaytonaCallError("DAYTONA_API_KEY is not set")
        with self._lock:
            if self._client is None:
                from daytona import Daytona, DaytonaConfig

                self._client = Daytona(DaytonaConfig(api_key=key)).v0
            return self._client

    def _sandbox(self, sandbox_id: str) -> Sandbox:
        """The handle of a sandbox, also of one that another process created."""
        known = self._sandboxes.get(sandbox_id)
        if known is None:
            known = self._connect().get(sandbox_id, request_timeout=REQUEST_TIMEOUT)
        return known


def _guarded[Answer](action: str, call: Callable[[], Answer]) -> Answer:
    """Make one call, and replace every error with one that is safe to show."""
    failure: DaytonaCallError
    try:
        return call()
    except DaytonaCallError as error:
        failure = error
    except ImportError:
        failure = DaytonaCallError("the daytona SDK is not installed: install raksa[gate]")
    except Exception as error:
        failure = _failure_of(action, error)
    # Raised out here, so the original is not even the context of the new error.
    raise failure


def _failure_of(action: str, error: Exception) -> DaytonaCallError:
    """The error that stands for one error of the SDK."""
    text = str(error).lower()
    if "snapshot" in text and "not found" in text:
        # Daytona answers 400 and not 404, so only the text tells this case apart.
        return SnapshotMissingError("the snapshot does not exist")
    status: Any = getattr(error, "status_code", None)
    suffix = f" (HTTP {status})" if isinstance(status, int) else ""
    return DaytonaCallError(
        f"daytona could not {action}: {type(error).__name__}{suffix}",
        status_code=status if isinstance(status, int) else None,
    )


def _moment(value: object) -> datetime | None:
    """The time in an answer of Daytona, or ``None`` when it cannot be read."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
