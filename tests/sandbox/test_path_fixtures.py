"""The path traversal fixtures leak the canary when their attack plan runs.

The sandbox runner does not exist yet (issue #33), so this suite does what the
runner will do: it boots the fixture with the boot script, with a canary
planted in the environment of the target, and it sends the requests of the
attack plan with the probe the runner uses.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

from raksa_core.ast_recon import scan_bundle
from raksa_core.fixtures import Fixture, load_fixture
from raksa_core.sandbox import _raksa_probe as probe
from raksa_core.sandbox.canary import generate_canary_value
from raksa_core.schemas import HttpRequestSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
BOOT_SCRIPT = REPO_ROOT / "raksa_core" / "sandbox" / "_raksa_boot.py"
FIXTURES_ROOT = REPO_ROOT / "fixtures"
HEALTH_PATH = "/__raksa_health"
BOOT_TIMEOUT_SECONDS = 60.0
FIXTURE_IDS = ["path-download", "path-preview"]


@dataclass(frozen=True)
class BootedFixture:
    """A fixture that runs, and the canary planted in it."""

    fixture: Fixture
    canary: str
    port: int


@pytest.fixture
def booted(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[BootedFixture]:
    """Boot one fixture with a canary in its environment."""
    fixture_id = request.param
    directory = FIXTURES_ROOT / fixture_id
    canary = generate_canary_value()
    port = _free_port()
    with tempfile.TemporaryDirectory() as log_directory:
        log_path = Path(log_directory) / "target.log"
        with log_path.open("w", encoding="utf-8") as log:
            process = subprocess.Popen(  # noqa: S603
                [sys.executable, str(BOOT_SCRIPT), "app.py"],
                cwd=directory,
                env={**os.environ, "RAKSA_CANARY_TENANT_B": canary, "RAKSA_PORT": str(port)},
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                _wait_for_health(port, log_path)
                monkeypatch.setattr(probe, "TARGET_URL", f"http://127.0.0.1:{port}")
                yield BootedFixture(fixture=load_fixture(directory), canary=canary, port=port)
            finally:
                process.terminate()
                process.wait(timeout=30)


@pytest.mark.parametrize("booted", FIXTURE_IDS, indirect=True)
def test_the_attack_plan_of_a_path_fixture_captures_the_canary(booted: BootedFixture) -> None:
    """The payload of the attack plan reads the planted canary."""
    attack = booted.fixture.spec.attack_plan.attacks[0]

    assert attack.vuln_class == "path_traversal"
    assert attack.target_canary_type == "tenant_b"
    result = _send(attack)

    assert result["status"] == 200
    assert booted.canary in result["body"]


@pytest.mark.parametrize("booted", FIXTURE_IDS, indirect=True)
def test_the_smoke_requests_of_a_path_fixture_do_not_capture_the_canary(
    booted: BootedFixture,
) -> None:
    """The benign requests still work, and they do not leak the canary."""
    for request in booted.fixture.spec.smoke_requests:
        result = _send(request)

        assert result["status"] == 200
        assert booted.canary not in result["body"]


@pytest.mark.parametrize("booted", FIXTURE_IDS, indirect=True)
def test_the_scanner_finds_the_path_sink_of_a_path_fixture(booted: BootedFixture) -> None:
    """The static scan reports the file access of the fixture."""
    result = scan_bundle(booted.fixture.bundle)

    sinks = [sink for sink in result.dangerous_sinks if sink.vuln_class == "path_traversal"]
    assert sinks, "the scan reported no path traversal sink"


def _send(request: HttpRequestSpec) -> dict[str, object]:
    """Send one request with the probe the sandbox runner uses."""
    spec = probe.RequestSpec(
        method=request.method,
        path=request.path,
        headers=dict(request.headers),
        query=dict(request.query),
        body=request.body,
    )
    return probe.send_request(spec)


def _free_port() -> int:
    """A port nobody listens on."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _wait_for_health(port: int, log_path: Path) -> None:
    """Wait until the target answers the health route of the harness."""
    deadline = time.monotonic() + BOOT_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            response = httpx.get(f"http://127.0.0.1:{port}{HEALTH_PATH}", timeout=5)
        except httpx.HTTPError:
            time.sleep(0.2)
            continue
        if response.status_code == 200:
            return
        time.sleep(0.2)
    pytest.fail(f"the target never answered the health route:\n{log_path.read_text()}")
