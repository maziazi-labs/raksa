"""Run a target in a Daytona cloud sandbox.

The rules (from the issue):

* every sandbox is new, starts from the prebuilt snapshot, blocks the network,
  is ephemeral and stops on its own when nobody talks to it. A snapshot that
  does not exist is a `SandboxUnavailableError`: a scan never builds one;
* the network block of Daytona is not enough on its own, so the target runs in
  a network namespace with nothing but ``lo``. ``_raksa_launch.py`` sets it up,
  checks it, and only then starts the target as UID 1000. Some hosts of Daytona
  put more than ``lo`` into every namespace: the runner then deletes the sandbox
  and tries a new one, and never starts the target there;
* the probe runs in the same namespace as UID 65534, so the target can reach
  neither its memory nor its output;
* a canary value travels in an uploaded file. It is never in a command line,
  which every process of the sandbox can read, nor in a label or an exception;
* a failure before the target starts deletes the sandbox and raises
  `SandboxUnavailableError`, so another runner can take over. A failure after
  that is a `SandboxBootError`, and the stage ends as ``ERROR_DEGRADED``;
* the calls of the SDK block, so each of them runs in a thread.
"""

from __future__ import annotations

import asyncio
import json
import math
import shlex
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from raksa_core.logging import get_logger
from raksa_core.redaction import Redactor
from raksa_core.sandbox import _raksa_launch as launcher
from raksa_core.sandbox._shared import (
    APP_PATH,
    DEFAULT_BOOT_TIMEOUT,
    HEALTH_PATH,
    LABEL_KEY,
    LABEL_SANDBOX,
    POLL_INTERVAL,
    PROBE_REQUEST_TIMEOUT,
    PROBE_SCRIPT,
    SEED_FILENAME,
    boot_message,
    env_file,
    file_in,
    probe_message,
)
from raksa_core.sandbox.base import (
    CanarySet,
    ProbeResult,
    SandboxBootError,
    SandboxSession,
    SandboxUnavailableError,
)
from raksa_core.sandbox.canary import canary_file
from raksa_core.sandbox.daytona_factory import (
    DaytonaCallError,
    DaytonaFactory,
    ExecResult,
    SandboxSpec,
    SnapshotMissingError,
)
from raksa_core.sandbox.snapshot import SANDBOX_DIR, snapshot_name
from raksa_core.schemas import ExecutionMode, HttpRequestSpec, TargetBundle

LAUNCHER_NAME: Final = "_raksa_launch.py"
LAUNCHER_PATH: Final = f"{launcher.STATE_DIR}/{LAUNCHER_NAME}"
LAUNCHER_COMMAND: Final = f"{launcher.PYTHON} -I {LAUNCHER_PATH}"

PROBE_ID: Final = 65534
"""The user and the group of the probe. The target is another user."""

PROBE_COMMAND: Final = (
    f"nsenter --net={launcher.NETNS_FILE} "
    f"setpriv --reuid={PROBE_ID} --regid={PROBE_ID} --clear-groups --no-new-privs "
    "--inh-caps=-all --bounding-set=-all "
    f"env -i PATH={launcher.SYSTEM_PATH} python -I {PROBE_SCRIPT}"
)
"""The probe. The shell of the toolbox opens its input and its error file as root."""

HEALTH_PROBE: Final = 0
"""The number of the probe input that asks for the health route."""

LAUNCH_TIMEOUT: Final = 30
STATUS_TIMEOUT: Final = 15
PROBE_TIMEOUT: Final = 30
"""How long a command in the sandbox may take, in seconds."""

START_ATTEMPTS: Final = 4
"""How many sandboxes one start may try when their hosts cannot isolate a target."""

MAX_TRANSIENT_RETRIES: Final = 1
"""How often one start repeats a sandbox that Daytona could not provision."""

TRANSIENT_RETRY_PAUSE: Final = 2.0
"""The wait before a sandbox that failed for a transient reason is tried again, in seconds."""

DELETE_ATTEMPTS: Final = 3
DELETE_PAUSE: Final = 0.5
"""How often a failed deletion is repeated, and the wait in between."""

_log = get_logger(__name__)


class _UnsuitableHostError(SandboxUnavailableError):
    """The launcher refused the host, before it started the target."""


class _TransientDaytonaError(SandboxUnavailableError):
    """Daytona could not provision the sandbox now, and may on another call."""


class DaytonaRunner:
    """The sandbox runner that uses the Daytona cloud."""

    def __init__(
        self,
        factory: DaytonaFactory,
        *,
        scan_timeout: float,
        snapshot: str | None = None,
        boot_timeout: float = DEFAULT_BOOT_TIMEOUT,
    ) -> None:
        self._factory = factory
        self._scan_timeout = scan_timeout
        self._snapshot = snapshot or snapshot_name()
        self._boot_timeout = boot_timeout

    @property
    def mode(self) -> ExecutionMode:
        """The execution mode of a sandbox of this runner."""
        return "LIVE_DAYTONA_SANDBOX"

    @property
    def snapshot(self) -> str:
        """The snapshot every sandbox starts from."""
        return self._snapshot

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> SandboxSession:
        """Boot a fresh sandbox with the target and return the session.

        Every sandbox is deleted when this method raises, also when it is
        cancelled while Daytona is still creating one.
        """
        files = _files_of(bundle, canaries)
        attempt = 1
        transient_retries = 0
        while True:
            try:
                return await self._start_once(files, bundle.entry_file, canaries)
            except _TransientDaytonaError as error:
                if transient_retries >= MAX_TRANSIENT_RETRIES:
                    raise
                transient_retries += 1
                _log.info("attempt %d met a transient failure: %s", attempt, error)
                await asyncio.sleep(TRANSIENT_RETRY_PAUSE)
                continue
            except _UnsuitableHostError as error:
                if attempt == START_ATTEMPTS:
                    raise
                _log.info("attempt %d found an unsuitable host: %s", attempt, error)
            attempt += 1

    async def _start_once(
        self, files: Mapping[str, bytes], entry: str, canaries: CanarySet
    ) -> SandboxSession:
        """Boot one sandbox. It is deleted when this method raises."""
        redactor = Redactor.from_canary_set(canaries)
        name = f"raksa-{uuid.uuid4().hex[:12]}"
        creation = _Creation(self._factory, self._spec(name), name)
        started = False
        failure: SandboxUnavailableError | SandboxBootError
        try:
            sandbox_id = await asyncio.to_thread(creation.run)
            await asyncio.to_thread(self._factory.upload, sandbox_id, files)
            await self._launch(sandbox_id, entry)
            started = True
            session = DaytonaSession(
                factory=self._factory, sandbox_id=sandbox_id, name=name, redactor=redactor
            )
            await session.wait_until_healthy(self._boot_timeout)
            return session
        except BaseException as error:
            await _settle(lambda: _discard(self._factory, name, creation.abandon()))
            if not isinstance(error, Exception):
                raise
            message = redactor.redact(self._message_of(error))
            if started:
                failure = SandboxBootError(message)
            elif isinstance(error, _UnsuitableHostError):
                failure = _UnsuitableHostError(message)
            elif _is_transient_daytona_error(error):
                failure = _TransientDaytonaError(message)
            else:
                failure = SandboxUnavailableError(message)
        # Raised out here, so the original is not the context of the new error.
        raise failure

    async def delete_stale(self) -> int:
        """Delete the sandboxes that a dead process left behind.

        A sandbox of raksa that is older than one scan may take belongs to
        nobody. The API calls this when it starts, so a failure is logged and
        never raised. Returns how many sandboxes were deleted.
        """
        limit = datetime.now(UTC) - timedelta(seconds=self._scan_timeout)

        def sweep() -> int:
            deleted = 0
            for sandbox in self._factory.list({LABEL_KEY: "1"}):
                # A sandbox of unknown age can belong to a scan that runs now.
                if sandbox.created_at is None or sandbox.created_at >= limit:
                    continue
                try:
                    self._factory.delete(sandbox.id)
                    deleted += 1
                except Exception as error:
                    _log.warning("a stale sandbox was not deleted: %s", type(error).__name__)
            return deleted

        try:
            return await asyncio.to_thread(sweep)
        except Exception as error:
            _log.warning("the stale sandboxes were not listed: %s", type(error).__name__)
            return 0

    def _spec(self, name: str) -> SandboxSpec:
        """The sandbox to ask for. Daytona counts idle time in whole minutes."""
        return SandboxSpec(
            snapshot=self._snapshot,
            labels={LABEL_KEY: "1", LABEL_SANDBOX: name},
            auto_stop_interval=max(1, math.ceil(self._scan_timeout / 60)),
        )

    async def _launch(self, sandbox_id: str, entry: str) -> None:
        """Start the target, and make sure that the launcher says so."""
        command = f"chmod 0500 {LAUNCHER_PATH} && {LAUNCHER_COMMAND} start {shlex.quote(entry)}"
        result = await asyncio.to_thread(self._factory.exec, sandbox_id, command, LAUNCH_TIMEOUT)
        answer = _document_of(result)
        if result.exit_code != 0 or answer.get("started") is not True:
            reason = answer.get("error") or f"the launcher ended with the code {result.exit_code}"
            message = f"the target was not started: {reason}"
            if answer.get("other_host") is True:
                raise _UnsuitableHostError(message)
            raise SandboxUnavailableError(message)

    def _message_of(self, error: Exception) -> str:
        """What a failed start tells. Only the messages of raksa are shown."""
        if isinstance(error, SnapshotMissingError):
            return (
                f"the snapshot {self._snapshot!r} does not exist; build it with "
                "`python -m raksa_core.sandbox.daytona_template`"
            )
        if isinstance(error, DaytonaCallError | SandboxUnavailableError | SandboxBootError):
            return str(error)
        return f"the sandbox failed: {type(error).__name__}"


class DaytonaSession:
    """One running copy of the target, inside a Daytona sandbox."""

    def __init__(
        self,
        *,
        factory: DaytonaFactory,
        sandbox_id: str,
        name: str,
        redactor: Redactor,
    ) -> None:
        self._factory = factory
        self._sandbox_id = sandbox_id
        self._name = name
        self._redactor = redactor
        self._probes = HEALTH_PROBE
        self._closed = False

    @property
    def sandbox_id(self) -> str:
        """The id Daytona gave to the sandbox."""
        return self._sandbox_id

    @property
    def labels(self) -> dict[str, str]:
        """The labels that find this sandbox, and only this one."""
        return {LABEL_SANDBOX: self._name}

    async def health(self) -> int:
        """The status of the health route, or 0 when the target does not answer yet."""
        results = await self._run_probe(HEALTH_PROBE, 1)
        return results[0].status

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        """Send the requests from inside the sandbox and return the answers."""
        self._probes += 1
        number = self._probes
        payload = {_probe_input(number): _payload(requests)}
        await self._call(lambda: self._factory.upload(self._sandbox_id, payload))
        return await self._run_probe(number, len(requests))

    async def close(self) -> None:
        """Delete the sandbox. A failure is logged and never raised.

        A caller that is cancelled meanwhile is cancelled after the deletion.
        """
        if self._closed:
            return
        self._closed = True
        await _settle(lambda: _discard(self._factory, self._name, self._sandbox_id))

    async def wait_until_healthy(self, deadline: float) -> None:
        """Wait until the target answers on the health route.

        A target that ends before it answers is a boot failure, and the
        message of the boot script says why.
        """
        loop = asyncio.get_running_loop()
        expires = loop.time() + deadline
        while True:
            if await self.health() == 200:
                return
            status = _document_of(await self._exec(f"{LAUNCHER_COMMAND} status", STATUS_TIMEOUT))
            if status.get("running") is not True:
                # Redacted before it is shortened: half a value is not recognised.
                log = self._redactor.redact(str(status.get("log", "")))
                raise SandboxBootError(boot_message(log))
            if loop.time() >= expires:
                raise SandboxBootError(
                    f"the target did not answer on {HEALTH_PATH} within {deadline} seconds"
                )
            await asyncio.sleep(POLL_INTERVAL)

    async def _run_probe(self, number: int, expected: int) -> list[ProbeResult]:
        """Run the probe on an input that is uploaded already."""
        errors = f"{launcher.STATE_DIR}/probe-{number}.err"
        timeout = max(PROBE_TIMEOUT, math.ceil(PROBE_REQUEST_TIMEOUT * expected) + 15)
        result = await self._exec(f"{PROBE_COMMAND} < {_probe_input(number)} 2> {errors}", timeout)
        if result.exit_code != 0:
            shown = await self._exec(f"cat {errors}", STATUS_TIMEOUT)
            text, err = map(self._redactor.redact, (result.output, shown.output))
            raise SandboxBootError(probe_message(text, err.encode("utf-8")))
        results = _results_of(result.output)
        if results is None or len(results) != expected:
            raise SandboxBootError("the probe of the sandbox did not answer every request")
        return results

    async def _exec(self, command: str, seconds: int) -> ExecResult:
        """Run a command in the sandbox. Daytona ends it after so many seconds."""
        return await self._call(lambda: self._factory.exec(self._sandbox_id, command, seconds))

    async def _call[Answer](self, call: Callable[[], Answer]) -> Answer:
        """Make one call. The target runs already, so a failure degrades the stage."""
        try:
            return await asyncio.to_thread(call)
        except DaytonaCallError as error:
            message = str(error)
        except Exception as error:
            message = f"the sandbox failed: {type(error).__name__}"
        raise SandboxBootError(self._redactor.redact(message))


class _Creation:
    """The creation of one sandbox, which can be given up while it runs.

    A thread cannot be cancelled. When the caller gives up, the thread goes on
    until Daytona answers, and then deletes the sandbox that nobody waits for.
    """

    def __init__(self, factory: DaytonaFactory, spec: SandboxSpec, name: str) -> None:
        self._factory = factory
        self._spec = spec
        self._name = name
        self._lock = threading.Lock()
        self._sandbox_id: str | None = None
        self._abandoned = False

    def run(self) -> str:
        """Create the sandbox and return its id. Blocks."""
        try:
            created = self._factory.create(self._spec)
        except Exception:
            # The sandbox can exist although the call failed, for example on a timeout.
            if self._is_abandoned():
                _discard(self._factory, self._name, None)
            raise
        with self._lock:
            self._sandbox_id = created
            abandoned = self._abandoned
        if abandoned:
            _discard(self._factory, self._name, created)
        return created

    def abandon(self) -> str | None:
        """Give up, and return the id of the sandbox when it exists already."""
        with self._lock:
            self._abandoned = True
            return self._sandbox_id

    def _is_abandoned(self) -> bool:
        with self._lock:
            return self._abandoned


def _files_of(bundle: TargetBundle, canaries: CanarySet) -> dict[str, bytes]:
    """Everything the sandbox needs, as absolute path -> content.

    The names of the bundle are checked before a sandbox exists. A bad name is
    the fault of the bundle, so no other runner has to try it.
    """
    files: dict[str, bytes] = {}
    for name, content in bundle.files.items():
        files[_app_path(name)] = content.encode("utf-8", errors="replace")
    if SEED_FILENAME in bundle.files:
        files[str(launcher.SEED_FILE)] = files[_app_path(SEED_FILENAME)]
    files[str(launcher.CANARY_FILE)] = canary_file(canaries).content.encode("utf-8")
    files[str(launcher.ENV_FILE)] = env_file(canaries).encode("utf-8")
    files[LAUNCHER_PATH] = (SANDBOX_DIR / LAUNCHER_NAME).read_bytes()
    health = HttpRequestSpec(method="GET", path=HEALTH_PATH)
    files[_probe_input(HEALTH_PROBE)] = _payload([health])
    return files


def _app_path(name: str) -> str:
    """Where one file of the bundle goes in the sandbox."""
    root = Path(APP_PATH)
    try:
        return file_in(root, name).as_posix()
    except ValueError:
        pass
    raise SandboxBootError(f"the bundle holds a file with an invalid name: {name!r}")


def _probe_input(number: int) -> str:
    """The file that holds the requests of one probe."""
    return f"{launcher.STATE_DIR}/probe-{number}.json"


def _payload(requests: Sequence[HttpRequestSpec]) -> bytes:
    """The requests, in the form the probe reads."""
    return json.dumps([request.model_dump() for request in requests]).encode("utf-8")


def _document_of(result: ExecResult) -> Mapping[str, Any]:
    """The JSON object a command printed, or an empty one."""
    try:
        document = json.loads(result.output)
    except ValueError:
        return {}
    return document if isinstance(document, dict) else {}


def _results_of(output: str) -> list[ProbeResult] | None:
    """The answers of the probe, or ``None`` when they cannot be read.

    The caller raises, and not this function: the errors of the parsers hold the
    output, and the output can hold a canary value.
    """
    try:
        document = json.loads(output)
        if not isinstance(document, list):
            return None
        return [ProbeResult.model_validate(result) for result in document]
    except (ValueError, ValidationError):
        return None


def _is_transient_daytona_error(error: Exception) -> bool:
    """Whether the same call can succeed when it is made again.

    A rate limit, a fault of the service and a timeout are worth one more call.
    A missing snapshot, a refused key and a call the service does not accept
    are not: they fail the same way every time.
    """
    if not isinstance(error, DaytonaCallError) or isinstance(error, SnapshotMissingError):
        return False
    if error.status_code == 429:
        return True
    if error.status_code is not None:
        return 500 <= error.status_code < 600
    return "timeout" in str(error).lower()


def _discard(factory: DaytonaFactory, name: str, sandbox_id: str | None) -> None:
    """Delete one sandbox. Blocks, and never raises.

    Without an id the sandbox is looked up by its label. When every attempt
    fails, Daytona deletes the sandbox itself once it has been idle.
    """
    problem = ""
    for attempt in range(DELETE_ATTEMPTS):
        if attempt:
            time.sleep(DELETE_PAUSE)
        try:
            if sandbox_id is not None:
                factory.delete(sandbox_id)
            else:
                for sandbox in factory.list({LABEL_SANDBOX: name}):
                    factory.delete(sandbox.id)
            return
        except Exception as error:
            problem = type(error).__name__
    _log.warning("the sandbox %s was not deleted: %s", name, problem)


async def _settle(call: Callable[[], None]) -> None:
    """Run a blocking call to its end, also when the caller is cancelled.

    A sandbox that is torn down while the scan is being cancelled has to be gone
    anyway. The cancellation is passed on afterwards.
    """
    task = asyncio.ensure_future(asyncio.to_thread(call))
    cancelled: asyncio.CancelledError | None = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as error:
            cancelled = error
    if cancelled is not None:
        raise cancelled
