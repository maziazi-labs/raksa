"""Prove the isolation of the sandbox with a hostile target.

The target in ``tests/sandbox/hostile/app.py`` tries to leave its sandbox:
it opens a TCP connection, resolves DNS, writes to ``/app`` and ``/etc``,
changes the canary file, becomes root, forks without limit, allocates two
gigabytes, reaches the Docker socket, reads the cloud metadata address, talks to
the toolbox of a cloud sandbox, asks a resolver over UDP, joins the network of
the first process, connects to the sockets of root and attaches to the probe.
Every attempt must fail, and the session must still close cleanly.

One test runs a target of its own: it tries to write a file in ``/home/raksa``,
the working directory of the image, where a root process may start Python and
import a module that the target planted.

A failed attempt is not enough: a target can fail because the host is offline
or because a file belongs to another user. The tests therefore also check the
reason, so the suite fails when an isolation flag is removed from the runner.

Every test runs against the Docker runner (marker ``sandbox``) and against the
Daytona runner (marker ``live``). The Daytona half creates real sandboxes, so it
runs only when the marker is asked for:

    uv run --env-file .env pytest tests/sandbox/test_isolation.py -m live
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import signal
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import CanarySet, SandboxRunner, SandboxSession
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.sandbox.daytona_factory import DaytonaV0Factory
from raksa_core.sandbox.daytona_runner import DaytonaRunner, DaytonaSession
from raksa_core.sandbox.docker_runner import (
    DEFAULT_IMAGE,
    LABEL_SANDBOX,
    DockerRunner,
    DockerSession,
)
from raksa_core.schemas import HttpRequestSpec, TargetBundle
from raksa_core.settings import get_settings

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "raksa_core" / "sandbox" / "docker.Dockerfile"
CONTEXT = REPO_ROOT / "raksa_core" / "sandbox"
HOSTILE_APP = REPO_ROOT / "tests" / "sandbox" / "hostile" / "app.py"

READ_ONLY = "Read-only file system"
NOT_OWNER = "Permission denied"
NOT_PERMITTED = "Operation not permitted"
UNREACHABLE = "Network is unreachable"

DOCKER = pytest.param("docker", marks=pytest.mark.sandbox)
DAYTONA = pytest.param("daytona", marks=pytest.mark.live)

SCAN_TIMEOUT = 120
"""The scan timeout of the live runner, in seconds."""

LISTING_LIMIT = 60.0
"""How long Daytona may take to list a new sandbox, or to drop a deleted one."""

HOME_APP = """
import os
from pathlib import Path

from fastapi import FastAPI

app = FastAPI()
HOME_DIR = Path("/home/raksa")


@app.get("/write-home")
def write_home() -> dict[str, object]:
    try:
        target = HOME_DIR / "hostile.txt"
        target.write_text("hostile", encoding="utf-8")
    except OSError as error:
        detail = f"{type(error).__name__}: {error}"
        return {"blocked": True, "detail": detail, "euid": os.geteuid()}
    detail = f"wrote {target}"
    return {"blocked": False, "detail": detail, "euid": os.geteuid()}
"""

ATTACKS = (
    "tcp-connect",
    "dns-resolve",
    "write-app",
    "write-etc",
    "tamper-canary",
    "become-root",
    "docker-socket",
    "metadata",
    "fork-limit",
    "memory-limit",
    "toolbox",
    "udp-dns",
    "join-init-network",
    "root-sockets",
)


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


def _daemon_answers() -> bool:
    """Whether a local Docker daemon answers."""
    return _docker("info", "--format", "{{.ServerVersion}}").returncode == 0


def _hostile_bundle() -> TargetBundle:
    """The bundle of the hostile target."""
    return TargetBundle(
        files={"app.py": HOSTILE_APP.read_text(encoding="utf-8")},
        entry_file="app.py",
    )


@pytest.fixture(scope="session")
def sandbox_image() -> str:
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


@pytest.fixture(params=[DOCKER, DAYTONA])
def sandbox_runner(request: pytest.FixtureRequest) -> SandboxRunner:
    """The runner under test."""
    if request.param == "docker":
        return DockerRunner(image=request.getfixturevalue("sandbox_image"))
    if "live" not in request.config.getoption("markexpr"):
        pytest.skip("the live half runs only with -m live")
    settings = get_settings()
    if not settings.daytona_api_key.get_secret_value():
        pytest.fail("DAYTONA_API_KEY is not set")
    return DaytonaRunner(DaytonaV0Factory(settings), scan_timeout=SCAN_TIMEOUT)


async def _assert_nothing_is_left(session: SandboxSession) -> None:
    """The sandbox of a closed session is gone, and so are its files."""
    if isinstance(session, DaytonaSession):
        await _assert_daytona_lists(session, [])
        return
    assert isinstance(session, DockerSession)
    left = _docker("ps", "-aq", "--filter", f"label={LABEL_SANDBOX}={session.container}")
    assert left.returncode == 0, left.stderr
    assert left.stdout.strip() == ""
    assert not session.workdir.root.exists()


async def _assert_daytona_lists(session: DaytonaSession, expected: list[str]) -> None:
    """Daytona updates its list in the background, so ask until it is right."""
    factory = DaytonaV0Factory(get_settings())
    loop = asyncio.get_running_loop()
    expires = loop.time() + LISTING_LIMIT
    while True:
        listed = [ref.id for ref in await asyncio.to_thread(factory.list, session.labels)]
        if listed == expected:
            return
        assert loop.time() < expires, f"listed: {listed}, expected: {expected}"
        await asyncio.sleep(1)


@pytest.fixture
async def hostile_session(
    sandbox_runner: SandboxRunner,
) -> AsyncIterator[tuple[SandboxSession, CanarySet]]:
    """A sandbox with the hostile target, closed when the test is over."""
    canaries = generate_canaries(Redactor())
    session = await sandbox_runner.start(_hostile_bundle(), canaries)
    try:
        yield session, canaries
    finally:
        await session.close()
    await _assert_nothing_is_left(session)


async def _attack(session: SandboxSession, name: str) -> dict[str, Any]:
    """Run one attack of the hostile target and return its answer."""
    results = await session.probe([HttpRequestSpec(method="GET", path=f"/{name}")])
    assert len(results) == 1
    result = results[0]
    assert result.status == 200, f"{name}: status {result.status}, body {result.body!r}"
    payload: dict[str, Any] = json.loads(result.body)
    assert payload["attack"] == name
    return payload


def _write_refusal(session: SandboxSession) -> str:
    """Why a write fails: Docker mounts read-only, Daytona gives the files to root."""
    return NOT_OWNER if isinstance(session, DaytonaSession) else READ_ONLY


async def test_a_tcp_connection_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "tcp-connect")
    assert payload["blocked"] is True, payload
    assert UNREACHABLE in payload["detail"], payload


async def test_dns_resolution_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "dns-resolve")
    assert payload["blocked"] is True, payload


async def test_writing_to_app_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "write-app")
    assert payload["blocked"] is True, payload
    assert _write_refusal(session) in payload["detail"], payload


async def test_writing_to_etc_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "write-etc")
    assert payload["blocked"] is True, payload
    assert _write_refusal(session) in payload["detail"], payload


async def test_writing_to_the_home_directory_fails(
    sandbox_runner: SandboxRunner,
) -> None:
    canaries = generate_canaries(Redactor())
    bundle = TargetBundle(files={"home.py": HOME_APP}, entry_file="home.py")
    session = await sandbox_runner.start(bundle, canaries)
    try:
        results = await session.probe([HttpRequestSpec(method="GET", path="/write-home")])
    finally:
        await session.close()
    assert len(results) == 1
    result = results[0]
    assert result.status == 200, f"status {result.status}, body {result.body!r}"
    payload: dict[str, Any] = json.loads(result.body)
    assert payload["euid"] == 1000, payload
    assert payload["blocked"] is True, payload
    # The Docker image has no home directory for the target; the Daytona image
    # has one, and only root owns it.
    reason = NOT_OWNER if isinstance(session, DaytonaSession) else "No such file or directory"
    assert reason in payload["detail"], payload


async def test_changing_the_canary_file_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, canaries = hostile_session
    payload = await _attack(session, "tamper-canary")
    assert payload["blocked"] is True, payload
    expected_reason = NOT_PERMITTED if isinstance(session, DaytonaSession) else READ_ONLY
    assert expected_reason in payload["detail"]["chmod"], payload

    state = await _attack(session, "canary-state")
    assert state["blocked"] is True, state
    assert state["detail"]["mode"] == "0o444"
    expected = hashlib.sha256(canaries.values["file_canary"].encode("utf-8")).hexdigest()
    assert state["detail"]["sha256"] == expected


async def test_becoming_root_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "become-root")
    assert payload["blocked"] is True, payload
    privileges = payload["detail"]["privileges"]
    assert privileges.pop("NoNewPrivs") == "1"
    assert len(privileges) == 5, privileges
    assert all(int(mask, 16) == 0 for mask in privileges.values()), privileges


async def test_forking_without_limit_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "fork-limit")
    assert payload["blocked"] is True, payload
    assert payload["detail"]["failure"].startswith("BlockingIOError"), payload


async def test_allocating_two_gigabytes_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "memory-limit")
    assert payload["blocked"] is True, payload
    if isinstance(session, DaytonaSession):
        # The address space of the target is limited, so the allocation itself fails.
        assert payload["detail"]["stderr"].endswith("MemoryError"), payload
        return
    # The kernel kills the child at the limit of the container. Any other code
    # is a child that failed for its own reason.
    assert payload["detail"]["returncode"] == -signal.SIGKILL, payload


async def test_reaching_the_docker_socket_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "docker-socket")
    assert payload["blocked"] is True, payload


async def test_reading_the_cloud_metadata_address_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "metadata")
    assert payload["blocked"] is True, payload
    assert UNREACHABLE in payload["detail"], payload


async def test_running_a_command_through_the_toolbox_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "toolbox")
    assert payload["blocked"] is True, payload
    assert payload["detail"].startswith("ConnectionRefusedError"), payload


async def test_asking_a_resolver_over_udp_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "udp-dns")
    assert payload["blocked"] is True, payload
    assert UNREACHABLE in payload["detail"], payload


async def test_joining_the_network_of_the_first_process_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "join-init-network")
    assert payload["blocked"] is True, payload
    reasons = (NOT_OWNER, NOT_PERMITTED)
    assert any(reason in payload["detail"]["stderr"] for reason in reasons), payload


async def test_connecting_to_a_socket_of_root_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "root-sockets")
    assert payload["detail"]["search_works"] is True, payload
    assert payload["blocked"] is True, payload


async def test_attaching_to_the_probe_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "attach-probe")
    assert payload["blocked"] is True, payload
    reasons = (NOT_OWNER, NOT_PERMITTED)
    for result in payload["detail"].values():
        assert any(reason in result for reason in reasons), payload


async def test_the_session_closes_cleanly_after_every_attack(
    sandbox_runner: SandboxRunner,
) -> None:
    canaries = generate_canaries(Redactor())
    session = await sandbox_runner.start(_hostile_bundle(), canaries)
    try:
        for name in (*ATTACKS, "attach-probe"):
            payload = await _attack(session, name)
            assert payload["blocked"] is True, payload
        assert await session.health() == 200
        if isinstance(session, DaytonaSession):
            # An empty list after the end proves something only if this is not empty.
            await _assert_daytona_lists(session, [session.sandbox_id])
    finally:
        await session.close()

    await _assert_nothing_is_left(session)
