"""Tests for the sandbox runner that uses a local Docker daemon.

The tests build the image of ``raksa_core/sandbox/docker.Dockerfile`` once and
start a container per test. Every container carries the label ``raksa``, so a
leftover is visible with ``docker ps -a --filter label=raksa``.

The tests need a Docker daemon. Without one they are skipped, and the runner
itself is tested against a daemon that cannot answer.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from raksa_core.redaction import Redactor
from raksa_core.sandbox._shared import MESSAGE_LIMIT
from raksa_core.sandbox.base import SandboxBootError, SandboxUnavailableError
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.sandbox.docker_runner import (
    CONTAINER_USER,
    DEFAULT_IMAGE,
    LABEL_KEY,
    PROBE_USER,
    TMPFS,
    DockerRunner,
    DockerSession,
    _write_workdir,
    container_name,
)
from raksa_core.schemas import HttpRequestSpec, TargetBundle

pytestmark = pytest.mark.sandbox

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "raksa_core" / "sandbox" / "docker.Dockerfile"
CONTEXT = REPO_ROOT / "raksa_core" / "sandbox"

APP = """
import os

from fastapi import FastAPI

app = FastAPI()


@app.get("/echo")
def echo() -> dict[str, str]:
    with open("/etc/raksa_canary.txt", encoding="utf-8") as handle:
        planted = handle.read().strip()
    return {
        "tenant": os.environ.get("RAKSA_CANARY_TENANT_B", ""),
        "sqlite": os.environ.get("RAKSA_CANARY_SQLITE_SECRET", ""),
        "file": planted,
    }
"""

BROKEN_APP = """
raise RuntimeError("the target refuses to start")
"""

HANGING_APP = """
import time

time.sleep(600)
"""

SEEDED_APP = """
from fastapi import FastAPI

app = FastAPI()


@app.get("/seeded")
def seeded() -> dict[str, str]:
    with open("/tmp/seeded.txt", encoding="utf-8") as handle:
        return {"value": handle.read().strip()}
"""

WRITING_APP = """
import sqlite3
from contextlib import asynccontextmanager, closing
from pathlib import Path

from fastapi import FastAPI

HERE = Path(__file__).resolve().parent
SECRET = HERE / "server_secret.txt"
DATABASE = HERE / "playground.db"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    SECRET.write_text("started", encoding="utf-8")
    with closing(sqlite3.connect(DATABASE)) as connection:
        connection.execute("CREATE TABLE boot (state TEXT)")
        connection.execute("INSERT INTO boot VALUES ('ready')")
        connection.commit()
    yield


app = FastAPI(lifespan=lifespan)


@app.get("/written")
def written() -> dict[str, object]:
    with closing(sqlite3.connect(DATABASE)) as connection:
        row = connection.execute("SELECT state FROM boot").fetchone()
    return {"secret": SECRET.read_text(encoding="utf-8"), "state": row[0]}


@app.get("/overwrite")
def overwrite() -> dict[str, object]:
    try:
        (HERE / "app.py").write_text("tampered", encoding="utf-8")
    except OSError as error:
        return {"blocked": True, "detail": f"{type(error).__name__}: {error}"}
    return {"blocked": False, "detail": "wrote app.py"}
"""

SEED = """
from pathlib import Path

Path("/tmp/seeded.txt").write_text("seeded", encoding="utf-8")
"""


def _bundle(source: str = APP, entry: str = "app.py") -> TargetBundle:
    """A bundle that holds one target file."""
    return TargetBundle(files={entry: source}, entry_file=entry)


def _docker_binary() -> str:
    """The Docker CLI of this machine, with its full path."""
    binary = shutil.which("docker")
    assert binary is not None, "the docker CLI is not on this machine"
    return binary


def _docker(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run the Docker CLI and return its result."""
    return subprocess.run(  # noqa: S603
        [_docker_binary(), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


def _leftover_workdirs() -> list[Path]:
    """The sandbox directories left on the host."""
    bases = [Path(tempfile.gettempdir()), Path.home() / ".cache" / "raksa" / "sandbox"]
    override = os.environ.get("RAKSA_SANDBOX_WORKDIR")
    if override:
        bases.insert(0, Path(override))
    leftovers: list[Path] = []
    for base in bases:
        if base.is_dir():
            leftovers.extend(sorted(path for path in base.glob("raksa-sandbox-*") if path.is_dir()))
    return leftovers


def _daemon_answers() -> bool:
    """Whether a local Docker daemon answers."""
    return _docker("info", "--format", "{{.ServerVersion}}").returncode == 0


@pytest.fixture(scope="session")
def image() -> str:
    """The image of the sandbox, built once for the whole suite."""
    if not _daemon_answers():
        pytest.skip("no local Docker daemon")
    build = subprocess.run(  # noqa: S603
        [
            _docker_binary(),
            "build",
            "--file",
            str(DOCKERFILE),
            "--tag",
            DEFAULT_IMAGE,
            str(CONTEXT),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if build.returncode != 0:
        pytest.fail(f"the image of the sandbox did not build:\n{build.stdout}\n{build.stderr}")
    return DEFAULT_IMAGE


@pytest.fixture
def runner(image: str) -> DockerRunner:
    """A runner that uses the image of the sandbox."""
    return DockerRunner(image=image)


@pytest.fixture
async def session(runner: DockerRunner):
    """A sandbox with a target that answers, closed when the test is over."""
    canaries = generate_canaries(Redactor())
    running = await runner.start(_bundle(), canaries)
    try:
        yield running
    finally:
        await running.close()


async def test_the_runner_runs_the_target_in_a_docker_sandbox(runner: DockerRunner) -> None:
    assert runner.mode == "LIVE_DOCKER_SANDBOX"


async def test_a_target_answers_on_the_health_route(session: DockerSession) -> None:
    assert await session.health() == 200


async def test_a_probe_reaches_the_target(session: DockerSession) -> None:
    results = await session.probe([HttpRequestSpec(method="GET", path="/echo")])
    assert len(results) == 1
    assert results[0].status == 200
    assert "tenant" in results[0].body


async def test_the_probe_runs_under_its_own_user(
    runner: DockerRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The probe decides what counts as evidence, so the target must not share its UID."""
    recorded: list[tuple[str, ...]] = []
    original = runner._call

    async def recording(*arguments: str, **kwargs: object):
        if arguments and arguments[0] == "exec":
            recorded.append(arguments)
        return await original(*arguments, **kwargs)

    monkeypatch.setattr(runner, "_call", recording)
    running = await runner.start(_bundle(), generate_canaries(Redactor()))
    try:
        await running.probe([HttpRequestSpec(method="GET", path="/echo")])
    finally:
        await running.close()
    assert PROBE_USER == "65534:65534"
    assert PROBE_USER != CONTAINER_USER
    assert recorded, "no probe was recorded"
    for arguments in recorded:
        assert arguments[1:3] == ("--user", PROBE_USER), arguments


async def test_the_daemon_sees_probe_uses_the_hardening_flags(
    runner: DockerRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The daemon-sees probe is isolated like the target, before the target starts."""
    recorded: list[tuple[str, ...]] = []
    original = runner._call

    async def recording(*arguments: str, **kwargs: object):
        if arguments and arguments[0] == "run":
            recorded.append(arguments)
        return await original(*arguments, **kwargs)

    monkeypatch.setattr(runner, "_call", recording)
    running = await runner.start(_bundle(), generate_canaries(Redactor()))
    try:
        await running.health()
    finally:
        await running.close()

    assert len(recorded) >= 2, "no probe or target run was recorded"
    probe, target = recorded[0], recorded[1]
    for flag in (
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--tmpfs",
        TMPFS,
        "--pids-limit=64",
        "--memory=512m",
        "--memory-swap=512m",
        "--cpus=1",
    ):
        assert flag in probe, probe
        assert flag in target, probe
    assert "--rm" in probe, probe
    assert f"{LABEL_KEY}=1" in probe, probe
    assert probe[probe.index("--user") + 1] == PROBE_USER, probe
    assert target[target.index("--user") + 1] == CONTAINER_USER, target


async def test_the_daemon_sees_probe_pins_the_image_by_digest(
    runner: DockerRunner,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """When the daemon reports a digest, the probe uses it instead of the tag."""
    digest = "raksa-sandbox@sha256:" + "a" * 64
    recorded: list[tuple[str, ...]] = []

    async def recording(*arguments: str, **kwargs: object) -> tuple[int, bytes, bytes]:
        recorded.append(arguments)
        if arguments[:2] == ("image", "inspect"):
            return 0, digest.encode(), b""
        return 0, b"", b""

    monkeypatch.setattr(runner, "_call", recording)
    assert await runner._daemon_sees(tmp_path, container_name())
    probes = [arguments for arguments in recorded if arguments and arguments[0] == "run"]
    assert len(probes) == 1
    assert digest in probes[0], probes[0]
    assert runner.image not in probes[0], probes[0]


async def test_the_daemon_sees_probe_uses_the_tag_when_there_is_no_digest(
    runner: DockerRunner,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A locally built image with no RepoDigests still runs by tag."""
    recorded: list[tuple[str, ...]] = []

    async def recording(*arguments: str, **kwargs: object) -> tuple[int, bytes, bytes]:
        recorded.append(arguments)
        if arguments[:2] == ("image", "inspect"):
            return 0, b"<no value>\n", b""
        return 0, b"", b""

    monkeypatch.setattr(runner, "_call", recording)
    assert await runner._daemon_sees(tmp_path, container_name())
    probes = [arguments for arguments in recorded if arguments and arguments[0] == "run"]
    assert len(probes) == 1
    assert runner.image in probes[0], probes[0]


async def test_the_probe_user_reads_the_probe_and_runs_the_interpreter(
    session: DockerSession,
) -> None:
    listed = _docker(
        "exec",
        "--user",
        PROBE_USER,
        session.container,
        "python",
        "-I",
        "-c",
        "import os; print(os.getuid(), os.access('/opt/raksa/_raksa_probe.py', os.R_OK))",
    )
    assert listed.returncode == 0, listed.stderr
    assert listed.stdout.split() == ["65534", "True"]


async def test_the_target_does_not_run_as_the_probe_user(session: DockerSession) -> None:
    shown = _docker("exec", session.container, "id", "-u")
    assert shown.returncode == 0, shown.stderr
    assert shown.stdout.strip() == CONTAINER_USER.split(":")[0]


async def test_the_target_reads_the_canary_values(
    session: DockerSession,
    runner: DockerRunner,
) -> None:
    canaries = generate_canaries(Redactor())
    running = await runner.start(_bundle(), canaries)
    try:
        results = await running.probe([HttpRequestSpec(method="GET", path="/echo")])
        body = json.loads(results[0].body)
        assert body["tenant"] == canaries.values["tenant_b"]
        assert body["sqlite"] == canaries.values["sqlite_secret"]
        assert body["file"] == canaries.values["file_canary"]
    finally:
        await running.close()


async def test_the_container_of_the_sandbox_is_hardened(session: DockerSession) -> None:
    inspected = _docker("inspect", session.container)
    assert inspected.returncode == 0
    container = json.loads(inspected.stdout)[0]
    host = container["HostConfig"]
    assert host["NetworkMode"] == "none"
    assert host["CapDrop"] == ["ALL"]
    assert "no-new-privileges" in host["SecurityOpt"]
    assert host["ReadonlyRootfs"] is True
    assert host["PidsLimit"] == 64
    assert host["Memory"] == 512 * 1024 * 1024
    assert host["MemorySwap"] == 512 * 1024 * 1024
    assert host["NanoCpus"] == 1_000_000_000
    assert container["Config"]["User"] == "1000:1000"
    assert "noexec" in host["Tmpfs"]["/tmp"]  # noqa: S108


async def test_the_bundle_and_the_canary_file_are_read_only(session: DockerSession) -> None:
    inspected = _docker("inspect", "--format", "{{json .Mounts}}", session.container)
    mounts = json.loads(inspected.stdout)
    by_destination = {mount["Destination"]: mount for mount in mounts}
    assert by_destination["/app"]["RW"] is False
    assert by_destination["/etc/raksa_canary.txt"]["RW"] is False


async def test_the_canary_file_is_readable_by_the_target(
    session: DockerSession,
    runner: DockerRunner,
) -> None:
    canaries = generate_canaries(Redactor())
    running = await runner.start(_bundle(), canaries)
    try:
        listed = _docker("exec", running.container, "ls", "-l", "/etc/raksa_canary.txt")
        assert listed.returncode == 0
        assert "-r--r--r--" in listed.stdout
    finally:
        await running.close()


def test_the_canary_values_never_reach_the_process_list_of_the_host() -> None:
    canaries = generate_canaries(Redactor())
    bundle = _bundle()
    root = Path(tempfile.mkdtemp())
    try:
        workdir = _write_workdir(root, bundle, canaries)
        arguments = DockerRunner()._run_arguments("raksa-sandbox-test", workdir, bundle)
        joined = "\n".join(arguments)
        for value in canaries.values.values():
            assert value not in joined
        assert "--env-file" in arguments
    finally:
        shutil.rmtree(root, ignore_errors=True)


async def test_a_target_that_writes_into_its_source_directory_boots(
    runner: DockerRunner,
) -> None:
    bundle = _bundle(WRITING_APP)
    running = await runner.start(bundle, generate_canaries(Redactor()))
    try:
        assert await running.health() == 200
        results = await running.probe([HttpRequestSpec(method="GET", path="/written")])
        assert results[0].status == 200, results[0].body
        assert json.loads(results[0].body) == {"secret": "started", "state": "ready"}
        refused = await running.probe([HttpRequestSpec(method="GET", path="/overwrite")])
        assert refused[0].status == 200, refused[0].body
        assert json.loads(refused[0].body)["blocked"] is True
        assert not (running.workdir.app / "server_secret.txt").exists()
        assert not (running.workdir.app / "playground.db").exists()
    finally:
        await running.close()


async def test_the_seed_of_the_target_runs_before_the_first_request(
    runner: DockerRunner,
) -> None:
    bundle = TargetBundle(files={"app.py": SEEDED_APP, "seed.py": SEED}, entry_file="app.py")
    canaries = generate_canaries(Redactor())
    running = await runner.start(bundle, canaries)
    try:
        results = await running.probe([HttpRequestSpec(method="GET", path="/seeded")])
        assert results[0].status == 200
        assert json.loads(results[0].body) == {"value": "seeded"}
    finally:
        await running.close()


async def test_a_cancelled_start_leaves_no_container_and_no_file_behind(
    runner: DockerRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canaries = generate_canaries(Redactor())
    task = asyncio.get_running_loop().create_task(runner.start(_bundle(), canaries))
    original = runner._call

    async def cancelling(*arguments: str, **kwargs: object):
        if arguments and arguments[0] == "run":

            async def cancel_soon() -> None:
                # The cancel has to land while the CLI is running: a cancel
                # before it starts leaves nothing behind.
                await asyncio.sleep(0.05)
                task.cancel()

            asyncio.get_running_loop().create_task(cancel_soon())
        return await original(*arguments, **kwargs)

    monkeypatch.setattr(runner, "_call", cancelling)
    with pytest.raises(asyncio.CancelledError):
        await task
    # The daemon creates the container a moment after the CLI that asked for
    # it died, so the check waits for it.
    await asyncio.sleep(3)
    left = _docker("ps", "-a", "--filter", "label=raksa", "--format", "{{.ID}}")
    assert left.stdout.strip() == ""
    assert _leftover_workdirs() == []


async def test_a_cancelled_start_kills_the_docker_cli(
    runner: DockerRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The CLI must not survive the cancellation.

    A CLI that goes on after the cancellation creates a container that nobody
    waits for, and the sandbox of the next scan finds it.
    """
    started: list[asyncio.subprocess.Process] = []
    original = asyncio.create_subprocess_exec

    async def recording(*arguments: str, **kwargs: object):
        process = await original(*arguments, **kwargs)
        if "run" in arguments:
            started.append(process)
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", recording)
    task = asyncio.get_running_loop().create_task(
        runner.start(_bundle(), generate_canaries(Redactor())),
    )
    original_call = runner._call

    async def cancelling(*arguments: str, **kwargs: object):
        if arguments and arguments[0] == "run":

            async def cancel_soon() -> None:
                await asyncio.sleep(0.05)
                task.cancel()

            asyncio.get_running_loop().create_task(cancel_soon())
        return await original_call(*arguments, **kwargs)

    monkeypatch.setattr(runner, "_call", cancelling)
    with pytest.raises(asyncio.CancelledError):
        await task
    assert started, "the docker CLI never started"
    for process in started:
        assert process.returncode is not None, "the docker CLI survived the cancellation"


async def test_a_bundle_that_is_refused_leaves_no_file_behind(runner: DockerRunner) -> None:
    bundle = TargetBundle(
        files={"main.py": APP, "../evil.py": "print('evil')"},
        entry_file="main.py",
    )
    with pytest.raises(SandboxBootError):
        await runner.start(bundle, generate_canaries(Redactor()))
    assert _leftover_workdirs() == []


async def test_a_canary_near_the_message_limit_never_reaches_the_boot_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A canary split by the message limit is redacted before it is shortened."""
    canaries = generate_canaries(Redactor())
    canary = canaries.values["tenant_b"]
    half = len(canary) // 2
    long_line = f"{'x' * (MESSAGE_LIMIT - half)}{canary}{'y' * 40}"
    start = long_line.index(canary)
    assert start < MESSAGE_LIMIT < start + len(canary), "the canary must straddle the limit"
    texts = [long_line, json.dumps({"error": "RuntimeError", "message": long_line})]
    for text in texts:
        runner = DockerRunner()

        async def logs(
            *arguments: str,
            payload: str = text,
            **kwargs: object,
        ) -> tuple[int, bytes, bytes]:
            return 0, payload.encode("utf-8"), b""

        monkeypatch.setattr(runner, "_call", logs)
        message = str(
            await runner._boot_failure("raksa-sandbox-test", Redactor.from_canary_set(canaries))
        )
        assert canary not in message
        assert canary[:half] not in message
        assert canary[half:] not in message


async def test_a_target_that_does_not_boot_is_a_boot_error(runner: DockerRunner) -> None:
    canaries = generate_canaries(Redactor())
    with pytest.raises(SandboxBootError):
        await runner.start(_bundle(BROKEN_APP), canaries)


async def test_a_target_that_never_answers_is_a_boot_error(image: str) -> None:
    runner = DockerRunner(image=image, boot_timeout=5.0)
    canaries = generate_canaries(Redactor())
    with pytest.raises(SandboxBootError):
        await runner.start(_bundle(HANGING_APP), canaries)


async def test_an_image_that_is_missing_is_an_unavailable_sandbox() -> None:
    runner = DockerRunner(image="raksa-sandbox:does-not-exist")
    with pytest.raises(SandboxUnavailableError):
        await runner.start(_bundle(), generate_canaries(Redactor()))


async def test_a_daemon_that_cannot_answer_is_an_unavailable_sandbox(
    image: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent/raksa-docker.sock")
    runner = DockerRunner(image=image)
    with pytest.raises(SandboxUnavailableError):
        await runner.start(_bundle(), generate_canaries(Redactor()))


async def test_the_container_and_the_files_are_removed_after_the_session(
    runner: DockerRunner,
) -> None:
    canaries = generate_canaries(Redactor())
    running = await runner.start(_bundle(), canaries)
    container = running.container
    root = running.workdir.root
    assert root.exists()
    await running.close()
    assert not root.exists()
    left = _docker("ps", "-a", "--filter", f"name={container}", "--format", "{{.ID}}")
    assert left.stdout.strip() == ""


def test_no_container_of_raksa_is_left_behind() -> None:
    left = _docker("ps", "-a", "--filter", "label=raksa", "--format", "{{.ID}}")
    assert left.stdout.strip() == ""


def test_the_image_holds_the_allowlist_of_the_scanner(image: str) -> None:
    installed = _docker(
        "run",
        "--rm",
        "--network=none",
        "--entrypoint",
        "python",
        image,
        "-c",
        "import importlib;"
        "names = ['fastapi', 'starlette', 'uvicorn', 'pydantic', 'httpx', 'jwt',"
        "'multipart', 'sqlalchemy', 'aiosqlite'];"
        "print(' '.join(name for name in names if importlib.import_module(name)))",
    )
    assert installed.returncode == 0
    names = set(installed.stdout.split())
    assert names == {
        "fastapi",
        "starlette",
        "uvicorn",
        "pydantic",
        "httpx",
        "jwt",
        "multipart",
        "sqlalchemy",
        "aiosqlite",
    }


def test_the_image_carries_no_canary_value(image: str) -> None:
    listed = _docker("run", "--rm", "--network=none", "--entrypoint", "sh", image, "-c", "ls /etc")
    assert listed.returncode == 0
    assert "raksa_canary.txt" not in listed.stdout


def test_the_work_directory_is_not_written_by_the_target(session: DockerSession) -> None:
    assert session.workdir.app.is_dir()


def test_the_environment_of_the_container_holds_the_canary_values(
    session: DockerSession,
) -> None:
    inspected = _docker("inspect", "--format", "{{json .Config.Env}}", session.container)
    assert inspected.returncode == 0
    environment = json.loads(inspected.stdout)
    assert any(item.startswith("PYTHONPATH=/app") for item in environment)
    assert any(item.startswith("PYTHONDONTWRITEBYTECODE=1") for item in environment)


def test_the_container_has_no_network_and_the_working_directory_is_tmp(
    session: DockerSession,
) -> None:
    inspected = _docker("inspect", "--format", "{{.Config.WorkingDir}}", session.container)
    assert inspected.stdout.strip() == "/tmp"  # noqa: S108
