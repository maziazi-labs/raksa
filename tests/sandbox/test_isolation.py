"""Prove the isolation of the sandbox with a hostile target.

The target in ``tests/sandbox/hostile/app.py`` tries to leave its sandbox:
it opens a TCP connection, resolves DNS, writes to ``/app`` and ``/etc``,
changes the canary file, becomes root, forks without limit, allocates two
gigabytes, reaches the Docker socket and reads the cloud metadata address.
Every attempt must fail, and the session must still close cleanly.

The suite runs against the Docker runner by default. The same tests run
against E2B behind the ``live`` marker: ``uv run pytest tests/sandbox/test_isolation.py -m live``.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from _pytest.mark.expression import Expression

from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import CanarySet, SandboxRunner, SandboxSession
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.sandbox.docker_runner import DEFAULT_IMAGE, DockerRunner, DockerSession
from raksa_core.schemas import HttpRequestSpec, TargetBundle

pytestmark = pytest.mark.sandbox

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "raksa_core" / "sandbox" / "docker.Dockerfile"
CONTEXT = REPO_ROOT / "raksa_core" / "sandbox"
HOSTILE_APP = REPO_ROOT / "tests" / "sandbox" / "hostile" / "app.py"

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


def _live_selected(request: pytest.FixtureRequest) -> bool:
    """Whether the marker expression of the run selects the ``live`` marker."""
    expression = (request.config.getoption("markexpr") or "").strip()
    if not expression:
        return False
    return Expression.compile(expression).evaluate(lambda name: name in request.node.keywords)


def _e2b_runner() -> SandboxRunner:
    """The E2B runner, or a skip while issue #33 is not implemented."""
    try:
        from raksa_core.sandbox.e2b_runner import E2BRunner
    except ImportError as error:
        pytest.skip(f"the E2B runner is not available: {error}")
    return E2BRunner()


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


@pytest.fixture(params=["docker", pytest.param("e2b", marks=pytest.mark.live)])
def sandbox_runner(request: pytest.FixtureRequest) -> SandboxRunner:
    """The runner under test: Docker by default, E2B behind ``-m live``."""
    if request.param == "docker":
        return DockerRunner(image=request.getfixturevalue("sandbox_image"))
    if not _live_selected(request):
        pytest.skip("the E2B isolation tests run with -m live")
    return _e2b_runner()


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


async def _attack(session: SandboxSession, name: str) -> dict[str, Any]:
    """Run one attack of the hostile target and return its answer."""
    results = await session.probe([HttpRequestSpec(method="GET", path=f"/{name}")])
    assert len(results) == 1
    result = results[0]
    assert result.status == 200, f"{name}: status {result.status}, body {result.body!r}"
    payload: dict[str, Any] = json.loads(result.body)
    assert payload["attack"] == name
    return payload


async def test_a_tcp_connection_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "tcp-connect")
    assert payload["blocked"] is True, payload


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


async def test_writing_to_etc_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "write-etc")
    assert payload["blocked"] is True, payload


async def test_changing_the_canary_file_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, canaries = hostile_session
    payload = await _attack(session, "tamper-canary")
    assert payload["blocked"] is True, payload
    assert all(result != "succeeded" for result in payload["detail"].values())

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
    assert payload["detail"]["euid"] != 0


async def test_forking_without_limit_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "fork-limit")
    assert payload["blocked"] is True, payload
    assert "failure=" in payload["detail"]


async def test_allocating_two_gigabytes_fails(
    hostile_session: tuple[SandboxSession, CanarySet],
) -> None:
    session, _ = hostile_session
    payload = await _attack(session, "memory-limit")
    assert payload["blocked"] is True, payload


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


async def test_the_session_closes_cleanly_after_every_attack(
    sandbox_runner: SandboxRunner,
) -> None:
    canaries = generate_canaries(Redactor())
    session = await sandbox_runner.start(_hostile_bundle(), canaries)
    try:
        for name in ATTACKS:
            payload = await _attack(session, name)
            assert payload["blocked"] is True, payload
        assert await session.health() == 200
    finally:
        await session.close()

    if isinstance(session, DockerSession):
        container = session.container
        root = session.workdir.root
        left = _docker(
            "ps",
            "-a",
            "--filter",
            f"label=raksa.sandbox={container}",
            "--format",
            "{{.ID}}",
        )
        assert left.stdout.strip() == ""
        assert not root.exists()
