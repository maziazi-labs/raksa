"""The Daytona runner, its factory and its launcher, without a network.

A fake factory stands in for Daytona and records every call. The live suite in
``tests/sandbox/test_isolation.py`` proves the isolation itself.
"""

from __future__ import annotations

import ast
import asyncio
import errno
import json
import logging
import subprocess
import threading
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from daytona.v0 import (
    DaytonaAuthenticationError,
    DaytonaBadRequestError,
    DaytonaNotFoundError,
    DaytonaProcessExecutionTimeoutError,
)

from raksa_core.redaction import Redactor
from raksa_core.sandbox import _raksa_launch as launcher
from raksa_core.sandbox import daytona_runner
from raksa_core.sandbox._shared import LABEL_KEY, LABEL_SANDBOX
from raksa_core.sandbox.base import CanarySet, SandboxBootError, SandboxUnavailableError
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.sandbox.daytona_factory import (
    DaytonaCallError,
    DaytonaV0Factory,
    ExecResult,
    SandboxRef,
    SandboxSpec,
    SnapshotMissingError,
)
from raksa_core.sandbox.daytona_runner import (
    MAX_TRANSIENT_RETRIES,
    START_ATTEMPTS,
    DaytonaRunner,
    DaytonaSession,
)
from raksa_core.sandbox.snapshot import snapshot_name
from raksa_core.schemas import HttpRequestSpec, TargetBundle
from raksa_core.settings import Settings

CORE = Path(launcher.__file__).resolve().parents[1]
LAUNCHER_SOURCE = Path(launcher.__file__).read_bytes()
STARTED = ExecResult(0, '{"started": true}')
UNSUITABLE = ExecResult(
    1, '{"error": "the network namespace holds other interfaces", "other_host": true}'
)
RUNNING = ExecResult(0, '{"running": true, "log": ""}')
GET_ROOT = HttpRequestSpec(method="GET", path="/")


def _answer(status: int = 200, body: str = "") -> dict[str, Any]:
    """One result of the probe."""
    return {"request": GET_ROOT.model_dump(), "status": status, "headers": {}, "body": body}


class FakeFactory:
    """Daytona, as far as the runner can tell."""

    def __init__(self) -> None:
        self.specs: list[SandboxSpec] = []
        self.commands: list[str] = []
        self.uploads: list[dict[str, bytes]] = []
        self.deleted: list[str] = []
        self.live: dict[str, SandboxRef] = {}
        self.labels: dict[str, dict[str, str]] = {}
        self.launches: list[ExecResult] = []
        self.health = 200
        self.status = RUNNING
        self.probe_answer: Callable[[], ExecResult] | None = None
        self.errors: dict[str, Exception | list[Exception]] = {}
        self.delete_failures = 0
        self.deletion = threading.Event()
        self.status_read = threading.Event()
        self.on_create: Callable[[], None] = lambda: None

    def _fail(self, call: str) -> None:
        error = self.errors.get(call)
        if isinstance(error, list):
            # A list is raised in order, one call at a time, and is empty at the end.
            if not error:
                return
            raise error.pop(0)
        if error is not None:
            raise error

    def add(self, sandbox_id: str, created_at: datetime | None, labels: dict[str, str]) -> None:
        self.live[sandbox_id] = SandboxRef(sandbox_id, created_at)
        self.labels[sandbox_id] = labels

    def create(self, spec: SandboxSpec) -> str:
        self.specs.append(spec)
        self.on_create()
        self._fail("create")
        sandbox_id = f"sandbox-{len(self.specs)}"
        self.add(sandbox_id, datetime.now(UTC), dict(spec.labels))
        self._fail("after-create")
        return sandbox_id

    def exec(self, sandbox_id: str, command: str, timeout: int) -> ExecResult:
        assert sandbox_id in self.live
        self.commands.append(command)
        if " start " in command:
            self._fail("launch")
            return self.launches.pop(0) if self.launches else STARTED
        if command.endswith(" status"):
            self.status_read.set()
            self._fail("status")
            return self.status
        if command.startswith("cat "):
            return ExecResult(0, "a line of the error file")
        self._fail("probe")
        if "probe-0.json" in command:
            return ExecResult(0, json.dumps([_answer(self.health)]))
        if self.probe_answer is not None:
            return self.probe_answer()
        return ExecResult(0, json.dumps([_answer(body="hello")]))

    def upload(self, sandbox_id: str, files: Mapping[str, bytes]) -> None:
        assert sandbox_id in self.live
        self.uploads.append(dict(files))
        self._fail("upload" if len(self.uploads) == 1 else "upload-probe")

    def delete(self, sandbox_id: str) -> None:
        self._fail("delete")
        if self.delete_failures:
            self.delete_failures -= 1
            raise DaytonaCallError("busy")
        self.deleted.append(sandbox_id)
        self.live.pop(sandbox_id, None)
        self.deletion.set()

    def list(self, labels: Mapping[str, str]) -> Sequence[SandboxRef]:
        self._fail("list")
        wanted = labels.items()
        return [ref for key, ref in self.live.items() if wanted <= self.labels[key].items()]


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(daytona_runner, "DELETE_PAUSE", 0)
    monkeypatch.setattr(daytona_runner, "POLL_INTERVAL", 0)
    monkeypatch.setattr(daytona_runner, "TRANSIENT_RETRY_PAUSE", 0.0)


@pytest.fixture
def factory() -> FakeFactory:
    return FakeFactory()


@pytest.fixture
def canaries() -> CanarySet:
    return generate_canaries(Redactor())


def _runner(factory: FakeFactory, **options: Any) -> DaytonaRunner:
    return DaytonaRunner(factory, scan_timeout=options.pop("scan_timeout", 60), **options)


def _bundle(**files: str) -> TargetBundle:
    return TargetBundle(files={"app.py": "app = 1", **files}, entry_file="app.py")


async def _start(factory: FakeFactory, canaries: CanarySet, **options: Any) -> DaytonaSession:
    session = await _runner(factory, **options).start(_bundle(), canaries)
    assert isinstance(session, DaytonaSession)
    return session


# --- what the runner asks for ------------------------------------------------


async def test_the_sandbox_is_cut_off_ephemeral_and_from_the_snapshot(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    session = await _start(factory, canaries)

    (spec,) = factory.specs
    assert spec.snapshot == snapshot_name()
    assert spec.network_block_all is True
    assert spec.ephemeral is True
    assert spec.labels[LABEL_KEY] == "1"
    assert session.labels == {LABEL_SANDBOX: spec.labels[LABEL_SANDBOX]}


@pytest.mark.parametrize(("seconds", "minutes"), [(1, 1), (60, 1), (61, 2), (600, 10)])
async def test_the_sandbox_stops_after_the_scan_timeout(
    factory: FakeFactory, canaries: CanarySet, seconds: int, minutes: int
) -> None:
    await _start(factory, canaries, scan_timeout=seconds)

    assert factory.specs[0].auto_stop_interval == minutes


def test_the_mode_names_daytona(factory: FakeFactory) -> None:
    assert _runner(factory).mode == "LIVE_DAYTONA_SANDBOX"


async def test_the_files_go_where_the_launcher_expects_them(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    bundle = _bundle(**{"seed.py": "seed = 1", "pkg/util.py": "util = 1"})
    await _runner(factory).start(bundle, canaries)

    files = factory.uploads[0]
    assert files["/app/app.py"] == b"app = 1"
    assert files["/app/pkg/util.py"] == b"util = 1"
    assert files["/tmp/seed.py"] == files["/app/seed.py"] == b"seed = 1"  # noqa: S108
    assert files["/etc/raksa_canary.txt"].decode() == canaries.values["file_canary"]
    planted = launcher.read_env(files["/run/raksa/target.env"].decode())
    assert planted == {
        "RAKSA_CANARY_TENANT_B": canaries.values["tenant_b"],
        "RAKSA_CANARY_SQLITE_SECRET": canaries.values["sqlite_secret"],
    }
    assert files["/run/raksa/_raksa_launch.py"] == LAUNCHER_SOURCE


async def test_the_launcher_is_private_and_the_entry_is_one_argument(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    entry = "a b;$(id).py"
    bundle = TargetBundle(files={entry: ""}, entry_file=entry)
    await _runner(factory).start(bundle, canaries)

    assert factory.commands[0] == (
        "chmod 0500 /run/raksa/_raksa_launch.py && "
        "/usr/local/bin/python -I /run/raksa/_raksa_launch.py start 'a b;$(id).py'"
    )


async def test_the_probe_runs_in_the_namespace_as_another_user(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    session = await _start(factory, canaries)
    results = await session.probe([GET_ROOT])

    assert [result.body for result in results] == ["hello"]
    command = factory.commands[-1]
    assert command == (
        "nsenter --net=/run/netns/raksa "
        "setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs "
        "--inh-caps=-all --bounding-set=-all "
        "env -i PATH=/usr/local/bin:/usr/bin:/bin python -I /opt/raksa/_raksa_probe.py "
        "< /run/raksa/probe-1.json 2> /run/raksa/probe-1.err"
    )
    payload = json.loads(factory.uploads[-1]["/run/raksa/probe-1.json"])
    assert payload == [GET_ROOT.model_dump()]


async def test_two_probes_never_share_a_file(factory: FakeFactory, canaries: CanarySet) -> None:
    session = await _start(factory, canaries)
    await asyncio.gather(session.probe([GET_ROOT]), session.probe([GET_ROOT]))

    names = [name for files in factory.uploads[1:] for name in files]
    assert sorted(names) == ["/run/raksa/probe-1.json", "/run/raksa/probe-2.json"]


async def test_no_canary_value_is_in_a_command_or_a_label(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    session = await _start(factory, canaries)
    leaking = HttpRequestSpec(method="GET", path="/", query={"q": canaries.values["tenant_b"]})
    await session.probe([leaking])
    await session.close()

    seen = "\n".join([*factory.commands, repr(factory.specs)])
    for value in canaries.values.values():
        assert value not in seen


# --- names of the bundle -----------------------------------------------------


@pytest.mark.parametrize("name", ["../etc/passwd", "/etc/passwd", "a/../../b", "nul\0.py"])
async def test_a_bad_name_is_refused_before_a_sandbox_exists(
    factory: FakeFactory, canaries: CanarySet, name: str
) -> None:
    with pytest.raises(SandboxBootError):
        await _runner(factory).start(_bundle(**{name: ""}), canaries)

    assert factory.specs == []


# --- failures before the target starts ---------------------------------------


@pytest.mark.parametrize("call", ["create", "after-create", "upload", "launch"])
async def test_a_failure_before_the_start_is_unavailable_and_leaves_nothing(
    factory: FakeFactory, canaries: CanarySet, call: str
) -> None:
    factory.errors[call] = DaytonaCallError("daytona could not do it")

    with pytest.raises(SandboxUnavailableError, match="could not do it") as caught:
        await _start(factory, canaries)

    assert factory.live == {}
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    "answer",
    [
        ExecResult(1, '{"error": "the toolbox is reachable"}'),
        ExecResult(1, STARTED.output),
        ExecResult(0, "{}"),
        ExecResult(0, "not json"),
        ExecResult(0, "[]"),
        ExecResult(137, ""),
    ],
)
async def test_a_launcher_that_does_not_confirm_the_start_is_unavailable(
    factory: FakeFactory, canaries: CanarySet, answer: ExecResult
) -> None:
    factory.launches = [answer]

    with pytest.raises(SandboxUnavailableError, match="not started"):
        await _start(factory, canaries)

    assert len(factory.specs) == 1
    assert factory.live == {}


async def test_a_canary_in_the_reason_of_the_launcher_is_redacted(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    secret = canaries.values["sqlite_secret"]
    factory.launches = [ExecResult(1, json.dumps({"error": f"bad line {secret}"}))]

    with pytest.raises(SandboxUnavailableError, match="bad line") as caught:
        await _start(factory, canaries)

    assert secret not in str(caught.value)


async def test_a_missing_snapshot_names_the_build_command_and_builds_nothing(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    factory.errors["create"] = SnapshotMissingError("the snapshot does not exist")

    with pytest.raises(SandboxUnavailableError, match=r"raksa_core\.sandbox\.daytona_template"):
        await _start(factory, canaries)


async def test_an_unsuitable_host_is_left_for_another_one(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    factory.launches = [UNSUITABLE, UNSUITABLE, STARTED]

    session = await _start(factory, canaries)

    assert session.sandbox_id == "sandbox-3"
    assert factory.deleted == ["sandbox-1", "sandbox-2"]
    assert len({spec.labels[LABEL_SANDBOX] for spec in factory.specs}) == 3


async def test_the_search_for_a_host_ends(factory: FakeFactory, canaries: CanarySet) -> None:
    factory.launches = [UNSUITABLE] * (START_ATTEMPTS + 1)

    with pytest.raises(SandboxUnavailableError, match="other interfaces"):
        await _start(factory, canaries)

    assert len(factory.specs) == START_ATTEMPTS
    assert factory.live == {}


# --- transient failures of Daytona -------------------------------------------

TRANSIENT_ERRORS = [
    DaytonaCallError(
        "daytona could not create the sandbox: DaytonaServerError (HTTP 429)", status_code=429
    ),
    DaytonaCallError(
        "daytona could not create the sandbox: DaytonaServerError (HTTP 503)", status_code=503
    ),
    DaytonaCallError(
        "daytona could not create the sandbox: DaytonaProcessExecutionTimeoutError",
        status_code=None,
    ),
]
PERMANENT_ERRORS = [
    SnapshotMissingError("the snapshot does not exist"),
    DaytonaCallError(
        "daytona could not create the sandbox: DaytonaBadRequestError (HTTP 400)", status_code=400
    ),
    DaytonaCallError(
        "daytona could not create the sandbox: DaytonaAuthenticationError (HTTP 401)",
        status_code=401,
    ),
    DaytonaCallError(
        "daytona could not create the sandbox: DaytonaAuthenticationError (HTTP 403)",
        status_code=403,
    ),
    DaytonaCallError("DAYTONA_API_KEY is not set"),
    DaytonaCallError("the daytona SDK is not installed: install raksa[gate]"),
]


@pytest.mark.parametrize("error", TRANSIENT_ERRORS, ids=["429", "503", "timeout"])
async def test_a_transient_failure_is_tried_once_more(
    factory: FakeFactory, canaries: CanarySet, error: DaytonaCallError
) -> None:
    factory.errors["create"] = [error]

    session = await _start(factory, canaries)

    assert session.sandbox_id == "sandbox-2"
    assert len(factory.specs) == 2


async def test_the_sandbox_of_a_transient_failure_is_deleted(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    factory.errors["after-create"] = [TRANSIENT_ERRORS[1]]

    session = await _start(factory, canaries)

    assert factory.deleted == ["sandbox-1"]
    assert list(factory.live) == ["sandbox-2"]
    assert session.sandbox_id == "sandbox-2"


async def test_a_transient_failure_after_the_upload_is_tried_once_more(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    factory.errors["upload"] = [TRANSIENT_ERRORS[1]]

    session = await _start(factory, canaries)

    assert factory.deleted == ["sandbox-1"]
    assert session.sandbox_id == "sandbox-2"


@pytest.mark.parametrize("error", TRANSIENT_ERRORS, ids=["429", "503", "timeout"])
async def test_two_transient_failures_give_up_after_one_retry(
    factory: FakeFactory, canaries: CanarySet, error: DaytonaCallError
) -> None:
    factory.errors["create"] = [error, error]

    with pytest.raises(SandboxUnavailableError, match="could not create the sandbox"):
        await _start(factory, canaries)

    assert len(factory.specs) == MAX_TRANSIENT_RETRIES + 1
    assert factory.live == {}


async def test_the_message_of_a_transient_failure_is_redacted(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    secret = canaries.values["tenant_b"]
    error = DaytonaCallError(f"daytona could not create the sandbox: {secret}", status_code=503)
    factory.errors["create"] = [error, error]

    with pytest.raises(SandboxUnavailableError) as caught:
        await _start(factory, canaries)

    assert secret not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    "error",
    PERMANENT_ERRORS,
    ids=["snapshot", "400", "401", "403", "no-key", "no-sdk"],
)
async def test_a_permanent_failure_is_not_tried_again(
    factory: FakeFactory, canaries: CanarySet, error: DaytonaCallError
) -> None:
    factory.errors["create"] = [error]

    with pytest.raises(SandboxUnavailableError):
        await _start(factory, canaries)

    assert len(factory.specs) == 1
    assert factory.live == {}


# --- failures after the target started ---------------------------------------


async def test_a_target_that_ends_is_a_boot_error_without_a_canary(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    secret = canaries.values["tenant_b"]
    # The value crosses the 200 characters a message is cut to.
    line = json.dumps({"error": "ValueError", "message": "x" * 190 + secret})
    factory.health = 0
    factory.status = ExecResult(0, json.dumps({"running": False, "log": f"noise\n{line}\n"}))

    with pytest.raises(SandboxBootError) as caught:
        await _start(factory, canaries)

    assert str(caught.value).startswith("xxx")
    assert secret[:8] not in str(caught.value)
    assert factory.live == {}


async def test_a_target_that_never_answers_is_a_boot_error(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    factory.health = 0

    with pytest.raises(SandboxBootError, match="did not answer"):
        await _start(factory, canaries, boot_timeout=0.01)

    assert factory.live == {}


@pytest.mark.parametrize("call", ["probe", "status"])
async def test_a_lost_sandbox_after_the_start_is_a_boot_error(
    factory: FakeFactory, canaries: CanarySet, call: str
) -> None:
    factory.health = 0
    factory.errors[call] = DaytonaCallError("daytona could not run a command")

    with pytest.raises(SandboxBootError, match="could not run"):
        await _start(factory, canaries)

    assert factory.live == {}


@pytest.mark.parametrize("call", ["upload-probe", "probe"])
async def test_a_probe_that_cannot_run_degrades_the_stage(
    factory: FakeFactory, canaries: CanarySet, call: str
) -> None:
    session = await _start(factory, canaries)
    secret = canaries.values["file_canary"]
    factory.errors[call] = RuntimeError(f"text with {secret}")

    with pytest.raises(SandboxBootError) as caught:
        await session.probe([GET_ROOT])

    assert str(caught.value) == "the sandbox failed: RuntimeError"
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    "output",
    ["", "not json {secret}", "{{}}", "[]", '[{{"status": "{secret}"}}]', "[1, 2]"],
)
async def test_an_answer_that_is_not_complete_is_never_evidence(
    factory: FakeFactory, canaries: CanarySet, output: str
) -> None:
    session = await _start(factory, canaries)
    secret = canaries.values["file_canary"]
    factory.probe_answer = lambda: ExecResult(0, output.format(secret=secret))

    with pytest.raises(SandboxBootError, match="did not answer every request") as caught:
        await session.probe([GET_ROOT])

    assert caught.value.__context__ is None


async def test_a_probe_that_fails_tells_why_without_a_canary(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    session = await _start(factory, canaries)
    secret = canaries.values["file_canary"]
    error = {"error": {"type": "InvalidRequestSpec", "message": f"bad path {secret}"}}
    factory.probe_answer = lambda: ExecResult(1, json.dumps(error))

    with pytest.raises(SandboxBootError, match="bad path") as caught:
        await session.probe([GET_ROOT])
    assert secret not in str(caught.value)

    factory.probe_answer = lambda: ExecResult(1, "")
    with pytest.raises(SandboxBootError, match="a line of the error file"):
        await session.probe([GET_ROOT])


# --- the end of a sandbox ----------------------------------------------------


async def test_close_deletes_once(factory: FakeFactory, canaries: CanarySet) -> None:
    session = await _start(factory, canaries)
    await session.close()
    await session.close()

    assert factory.deleted == ["sandbox-1"]


async def test_close_repeats_a_deletion_that_failed(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    session = await _start(factory, canaries)
    factory.delete_failures = 2
    await session.close()

    assert factory.live == {}


async def test_close_never_raises(
    factory: FakeFactory, canaries: CanarySet, caplog: pytest.LogCaptureFixture
) -> None:
    session = await _start(factory, canaries)
    factory.errors["delete"] = RuntimeError("secret text of the SDK")

    with caplog.at_level(logging.WARNING, logger="raksa"):
        await session.close()

    assert "was not deleted: RuntimeError" in caplog.text
    assert "secret text" not in caplog.text


@pytest.mark.parametrize("creation_fails", [False, True])
async def test_a_start_cancelled_during_the_creation_deletes_the_late_sandbox(
    factory: FakeFactory, canaries: CanarySet, creation_fails: bool
) -> None:
    if creation_fails:
        # The sandbox exists, but its id never arrives, as after a timeout.
        factory.errors["after-create"] = DaytonaCallError("timeout")
    entered, release = threading.Event(), threading.Event()

    def wait() -> None:
        entered.set()
        release.wait(5)

    factory.on_create = wait
    task = asyncio.create_task(_start(factory, canaries))
    await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 2)

    release.set()
    assert await asyncio.to_thread(factory.deletion.wait, 5)
    assert factory.deleted == ["sandbox-1"]
    assert factory.live == {}


async def test_a_start_cancelled_after_the_launch_deletes_the_sandbox(
    factory: FakeFactory, canaries: CanarySet
) -> None:
    factory.health = 0
    task = asyncio.create_task(_start(factory, canaries))
    assert await asyncio.to_thread(factory.status_read.wait, 5)
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
    assert factory.live == {}


async def test_a_cancelled_close_still_deletes(factory: FakeFactory, canaries: CanarySet) -> None:
    session = await _start(factory, canaries)
    entered, release = threading.Event(), threading.Event()
    delete = factory.delete

    def slow(sandbox_id: str) -> None:
        entered.set()
        release.wait(5)
        delete(sandbox_id)

    factory.delete = slow  # type: ignore[method-assign]
    task = asyncio.create_task(session.close())
    await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    await asyncio.sleep(0.05)
    assert not task.done(), "the caller goes on before the sandbox is deleted"
    release.set()

    with pytest.raises(asyncio.CancelledError):
        await task
    assert factory.live == {}


async def test_only_stale_sandboxes_of_raksa_are_swept(factory: FakeFactory) -> None:
    now = datetime.now(UTC)
    ours = {LABEL_KEY: "1"}
    factory.add("old", now - timedelta(seconds=61), ours)
    factory.add("running", now - timedelta(seconds=30), ours)
    factory.add("unknown-age", None, ours)
    factory.add("someone-else", now - timedelta(days=1), {"team": "x"})

    assert await _runner(factory).delete_stale() == 1
    assert factory.deleted == ["old"]


@pytest.mark.parametrize("call", ["list", "delete"])
async def test_a_sweep_that_fails_never_stops_the_api(factory: FakeFactory, call: str) -> None:
    factory.add("old", datetime.now(UTC) - timedelta(days=1), {LABEL_KEY: "1"})
    factory.errors[call] = DaytonaCallError("no")

    assert await _runner(factory).delete_stale() == 0


# --- the factory -------------------------------------------------------------


class FakeClient:
    """The v0 client of the SDK."""

    def __init__(self) -> None:
        self.params: Any = None
        self.error: Exception | None = None
        self.exit_code: int | None = 0
        self.calls: list[Any] = []
        self.created_at: Any = "2026-12-24T13:27:29.482Z"
        self.box = SimpleNamespace(
            id="box-1",
            created_at=self.created_at,
            process=SimpleNamespace(exec=self._exec),
            fs=SimpleNamespace(upload_files=self._upload),
            delete=self._delete,
        )

    def _raise(self) -> None:
        if self.error is not None:
            raise self.error

    def create(self, params: Any, *, timeout: float) -> Any:
        self._raise()
        self.params = params
        return self.box

    def get(self, sandbox_id: str, request_timeout: float) -> Any:
        self._raise()
        self.calls.append(("get", sandbox_id))
        return self.box

    def list(self, query: Any, request_timeout: float) -> Any:
        self._raise()
        self.calls.append(("list", query.labels))
        return iter([self.box])

    def _exec(self, command: str, *, cwd: str, timeout: int) -> Any:
        self._raise()
        self.calls.append(("exec", command, cwd, timeout))
        return SimpleNamespace(exit_code=self.exit_code, result="out")

    def _upload(self, files: Any, *, timeout: int) -> None:
        self._raise()
        self.calls.append(("upload", [(item.destination, item.source) for item in files]))

    def _delete(self, *, timeout: float) -> None:
        self._raise()
        self.calls.append(("delete",))


API_KEY = "dtn-test-77aa-do-not-leak"
SPEC = SandboxSpec(snapshot="snap", labels={"raksa": "1"}, auto_stop_interval=3)


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> FakeClient:
    fake = FakeClient()

    def connect(config: Any) -> SimpleNamespace:
        assert config.api_key == API_KEY
        return SimpleNamespace(v0=fake)

    monkeypatch.setattr("daytona.Daytona", connect)
    return fake


def _factory(key: str = API_KEY) -> DaytonaV0Factory:
    return DaytonaV0Factory(Settings(_env_file=None, daytona_api_key=key))


def test_the_factory_passes_the_isolation_on_to_the_sdk(client: FakeClient) -> None:
    assert _factory().create(SPEC) == "box-1"

    assert client.params.snapshot == "snap"
    assert client.params.labels == {"raksa": "1"}
    assert client.params.network_block_all is True
    assert client.params.ephemeral is True
    assert client.params.auto_delete_interval == 0
    assert client.params.auto_stop_interval == 3


def test_the_factory_makes_the_other_calls(client: FakeClient) -> None:
    factory = _factory()
    factory.create(SPEC)

    assert factory.exec("box-1", "true", 7) == ExecResult(0, "out")
    factory.upload("box-1", {"/a": b"x"})
    factory.delete("box-1")
    (found,) = factory.list({"raksa": "1"})

    assert found == SandboxRef("box-1", datetime(2026, 12, 24, 13, 27, 29, 482000, tzinfo=UTC))
    assert client.calls == [
        ("exec", "true", "/", 7),
        ("upload", [("/a", b"x")]),
        ("delete",),
        ("list", {"raksa": "1"}),
    ]


def test_a_command_without_an_exit_code_did_not_end_well(client: FakeClient) -> None:
    client.exit_code = None

    assert _factory().exec("box-1", "true", 7).exit_code != 0


@pytest.mark.parametrize("value", [None, "", "yesterday"])
def test_a_creation_time_that_cannot_be_read_is_unknown(client: FakeClient, value: object) -> None:
    client.box.created_at = value

    assert _factory().list({})[0].created_at is None


def test_deleting_a_sandbox_that_is_gone_is_no_error(client: FakeClient) -> None:
    client.error = DaytonaNotFoundError("gone")

    _factory().delete("box-1")


def test_the_missing_snapshot_is_told_apart(client: FakeClient) -> None:
    client.error = DaytonaBadRequestError("Snapshot snap not found. Did you add it?")

    with pytest.raises(SnapshotMissingError):
        _factory().create(SPEC)


@pytest.mark.parametrize(
    "error",
    [
        DaytonaAuthenticationError(f"the key {API_KEY} is wrong", status_code=401),
        DaytonaProcessExecutionTimeoutError(f"timeout {API_KEY}"),
        ValueError(f"unexpected {API_KEY}"),
    ],
)
def test_the_text_of_an_sdk_error_stays_inside_the_factory(
    client: FakeClient, error: Exception
) -> None:
    client.error = error

    with pytest.raises(DaytonaCallError, match=type(error).__name__) as caught:
        _factory().exec("box-1", "true", 7)

    assert API_KEY not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_the_status_of_an_sdk_error_travels_along(client: FakeClient) -> None:
    client.error = DaytonaAuthenticationError("nope", status_code=401)

    with pytest.raises(DaytonaCallError) as caught:
        _factory().exec("box-1", "true", 7)

    assert caught.value.status_code == 401


def test_an_sdk_error_without_a_status_carries_none(client: FakeClient) -> None:
    client.error = ValueError("no status")

    with pytest.raises(DaytonaCallError) as caught:
        _factory().exec("box-1", "true", 7)

    assert caught.value.status_code is None
    assert DaytonaCallError("of raksa").status_code is None


def test_without_a_key_the_sdk_is_never_built(
    client: FakeClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DAYTONA_API_KEY", API_KEY)

    with pytest.raises(DaytonaCallError, match="DAYTONA_API_KEY is not set"):
        _factory(key="").create(SPEC)
    assert client.params is None


def test_only_the_factory_and_the_builder_import_the_sdk() -> None:
    importers = set()
    for path in CORE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(name.split(".")[0] == "daytona" for name in names):
                importers.add(path.name)

    assert importers == {"daytona_factory.py", "daytona_template.py"}


# --- the launcher ------------------------------------------------------------


class FakeKernel:
    """What the launcher sees of the sandbox."""

    def __init__(self) -> None:
        self.interfaces = ["lo"]
        self.toolbox: Exception | None = ConnectionRefusedError()
        self.steps: list[str] = []
        self.command: list[str] = []
        self.options: dict[str, Any] = {}


@pytest.fixture
def kernel(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeKernel:
    """A sandbox in a temporary directory, with every privileged call replaced."""
    fake = FakeKernel()
    state = tmp_path / "run"
    app = tmp_path / "app"
    (app / "pkg").mkdir(parents=True)
    (app / "pkg" / "app.py").write_text("app = 1", encoding="utf-8")
    state.mkdir()
    (state / "target.env").write_text("RAKSA_CANARY_TENANT_B=v1\n", encoding="utf-8")
    (tmp_path / "canary").write_text("v2", encoding="utf-8")
    netns = tmp_path / "netns"
    netns.touch()
    for name, value in {
        "STATE_DIR": state,
        "ENV_FILE": state / "target.env",
        "LOG_FILE": state / "target.log",
        "PID_FILE": state / "target.pid",
        "APP_DIR": app,
        "CANARY_FILE": tmp_path / "canary",
        "SEED_FILE": tmp_path / "seed.py",
        "NETNS_FILE": netns,
        "WORKDIR": str(tmp_path),
    }.items():
        monkeypatch.setattr(launcher, name, value)

    class Process:
        pid = 4242

        def __init__(self, command: list[str], **options: Any) -> None:
            fake.steps.append("target")
            fake.command = command
            fake.options = options

        def kill(self) -> None:
            fake.steps.append("killed")

    class Connected:
        def __enter__(self) -> None:
            return None

        def __exit__(self, *_: object) -> None:
            return None

    def reach(address: object, timeout: float) -> Any:
        fake.steps.append("toolbox")
        assert address == ("127.0.0.1", 2280)
        if fake.toolbox is not None:
            raise fake.toolbox
        return Connected()

    real_stat = launcher.os.stat

    def stat(path: Any, **options: Any) -> Any:
        return real_stat(netns if path == "/proc/self/ns/net" else path, **options)

    monkeypatch.setattr(launcher.os, "chown", lambda *_: None)
    monkeypatch.setattr(launcher.os, "stat", stat)
    monkeypatch.setattr(launcher.subprocess, "Popen", Process)
    monkeypatch.setattr(launcher.socket, "create_connection", reach)
    monkeypatch.setattr(
        launcher.socket, "if_nameindex", lambda: list(enumerate(fake.interfaces, start=1))
    )
    for step in ("enter_network_namespace", "enter_private_tmp"):
        monkeypatch.setattr(launcher, step, lambda step=step: fake.steps.append(step))
    monkeypatch.setattr(launcher, "_start_time", lambda pid: "99" if pid == 4242 else "")
    return fake


def _launch(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, Any]]:
    code = launcher.main(argv)
    return code, json.loads(capsys.readouterr().out)


def test_the_target_starts_only_after_every_check(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _launch(capsys, "start", "pkg/app.py") == (0, {"started": True})

    assert kernel.steps == ["enter_network_namespace", "enter_private_tmp", "toolbox", "target"]


def test_the_target_is_unprivileged_and_limited(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str]
) -> None:
    _launch(capsys, "start", "pkg/app.py")

    command = " ".join(kernel.command)
    assert command == (
        "/usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs "
        "--inh-caps=-all --bounding-set=-all "
        "/usr/bin/prlimit --nproc=64 --as=805306368 --fsize=67108864 "
        "/usr/local/bin/python /opt/raksa/_raksa_boot.py pkg/app.py"
    )
    assert kernel.options["start_new_session"] is True
    assert kernel.options["stdin"] == subprocess.DEVNULL
    assert kernel.options["env"]["RAKSA_CANARY_TENANT_B"] == "v1"
    assert kernel.options["env"]["PYTHONPATH"] == str(launcher.APP_DIR)
    assert "v1" not in command


def test_the_environment_of_the_sandbox_does_not_reach_the_target(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DAYTONA_SANDBOX_ID", "x")
    _launch(capsys, "start", "pkg/app.py")

    assert "DAYTONA_SANDBOX_ID" not in kernel.options["env"]


def test_the_files_get_their_modes(kernel: FakeKernel, capsys: pytest.CaptureFixture[str]) -> None:
    _launch(capsys, "start", "pkg/app.py")

    def mode(path: Path) -> int:
        return path.stat().st_mode & 0o777

    assert mode(launcher.STATE_DIR) == 0o700
    assert mode(launcher.ENV_FILE) == 0o400
    assert mode(launcher.CANARY_FILE) == 0o444
    assert mode(launcher.APP_DIR / "pkg") == 0o755
    assert mode(launcher.APP_DIR / "pkg" / "app.py") == 0o444
    assert mode(launcher.LOG_FILE) == 0o600


@pytest.mark.parametrize("interfaces", [["lo", "eth0"], ["lo", "gre0", "sit0"], [], ["eth0"]])
def test_another_interface_asks_for_another_host(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str], interfaces: list[str]
) -> None:
    kernel.interfaces = interfaces

    code, answer = _launch(capsys, "start", "pkg/app.py")

    assert code == 1
    assert answer["other_host"] is True
    assert "target" not in kernel.steps


@pytest.mark.parametrize(
    "toolbox", [None, TimeoutError(), OSError(errno.ENETUNREACH, "unreachable")]
)
def test_a_toolbox_that_is_not_refused_stops_the_launcher(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str], toolbox: Exception | None
) -> None:
    kernel.toolbox = toolbox

    code, answer = _launch(capsys, "start", "pkg/app.py")

    assert code == 1
    assert "toolbox" in answer["error"]
    assert answer["other_host"] is False
    assert "target" not in kernel.steps


def test_a_name_for_another_namespace_stops_the_launcher(
    kernel: FakeKernel,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    other = tmp_path / "other"
    other.touch()
    monkeypatch.setattr(launcher, "NETNS_FILE", other)

    code, answer = _launch(capsys, "start", "pkg/app.py")

    assert code == 1
    assert "not the one of the target" in answer["error"]
    assert "target" not in kernel.steps


def test_the_target_gets_a_new_tmp_that_holds_the_seed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    steps: list[Any] = []
    seed = tmp_path / "seed.py"
    seed.write_text("seed = 1", encoding="utf-8")

    def mount(*arguments: str) -> None:
        steps.append(arguments)
        if "tmpfs" in arguments:
            seed.unlink()  # the new file system is empty

    monkeypatch.setattr(launcher.sys, "platform", "linux")
    monkeypatch.setattr(launcher.os, "CLONE_NEWNS", 0x20000, raising=False)
    monkeypatch.setattr(launcher.os, "unshare", steps.append, raising=False)
    monkeypatch.setattr(launcher.os, "chown", lambda *arguments: steps.append(arguments))
    monkeypatch.setattr(launcher, "_mount", mount)
    monkeypatch.setattr(launcher, "SEED_FILE", seed)

    launcher.enter_private_tmp()

    options = "rw,noexec,nosuid,nodev,size=64m,mode=1777"
    assert steps == [
        0x20000,
        ("--make-rprivate", "/"),
        ("-t", "tmpfs", "-o", options, "tmpfs", "/tmp"),  # noqa: S108
        (seed, 0, 0),
    ]
    assert seed.read_text(encoding="utf-8") == "seed = 1"
    assert seed.stat().st_mode & 0o777 == 0o444


def test_the_network_namespace_is_new_and_gets_its_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    steps: list[Any] = []
    name = tmp_path / "netns" / "raksa"
    monkeypatch.setattr(launcher.sys, "platform", "linux")
    monkeypatch.setattr(launcher.os, "CLONE_NEWNET", 0x40000000, raising=False)
    monkeypatch.setattr(launcher.os, "unshare", steps.append, raising=False)
    monkeypatch.setattr(launcher, "_bring_loopback_up", lambda: steps.append("lo"))
    monkeypatch.setattr(launcher, "_mount", lambda *arguments: steps.append(arguments))
    monkeypatch.setattr(launcher, "NETNS_FILE", name)

    launcher.enter_network_namespace()

    assert steps == [0x40000000, "lo", ("--bind", "/proc/self/ns/net", str(name))]
    assert name.exists()


def test_a_target_that_cannot_be_recorded_is_killed(
    kernel: FakeKernel,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(launcher, "PID_FILE", tmp_path / "missing" / "target.pid")

    code, answer = _launch(capsys, "start", "pkg/app.py")

    assert code == 1
    assert answer == {"error": "the launcher failed: FileNotFoundError"}
    assert kernel.steps[-2:] == ["target", "killed"]


def test_an_unexpected_failure_tells_only_its_type(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail() -> None:
        raise OSError("quotes v1")

    monkeypatch.setattr(launcher, "enter_private_tmp", fail)

    code, answer = _launch(capsys, "start", "pkg/app.py")

    assert code == 1
    assert answer == {"error": "the launcher failed: OSError"}
    assert "target" not in kernel.steps


@pytest.mark.parametrize("argv", [(), ("start",), ("stop",), ("status", "x")])
def test_an_unknown_command_is_an_error(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str], argv: tuple[str, ...]
) -> None:
    assert _launch(capsys, *argv)[0] == 1
    assert kernel.steps == []


def test_the_status_tells_the_target_from_a_later_process(
    kernel: FakeKernel, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _launch(capsys, "start", "pkg/app.py")
    launcher.LOG_FILE.write_text("a line\n", encoding="utf-8")
    assert _launch(capsys, "status") == (0, {"running": True, "log": "a line\n"})

    for later in ("100", ""):
        monkeypatch.setattr(launcher, "_start_time", lambda _, later=later: later)
        assert _launch(capsys, "status")[1]["running"] is False


def test_the_tail_of_the_log_never_starts_inside_a_line(kernel: FakeKernel) -> None:
    secret = "s" * 100
    filler = "y" * (launcher.LOG_TAIL_BYTES - 51)
    launcher.LOG_FILE.write_text(f"{secret}\n{filler}", encoding="utf-8")

    assert launcher.log_tail() == filler


@pytest.mark.parametrize(("state", "expected"), [("S", "777"), ("Z", ""), ("X", "")])
def test_a_zombie_does_not_run(monkeypatch: pytest.MonkeyPatch, state: str, expected: str) -> None:
    fields = [state, *["0"] * 18, "777", "0"]
    text = f"12 (a) b (c)) {' '.join(fields)}"
    monkeypatch.setattr(launcher.Path, "read_text", lambda *_, **__: text)

    assert launcher._start_time(12) == expected
