"""The command injection fixtures leak the canary planted at /etc/raksa_canary.txt.

The targets run in a slim Docker container with no network egress. The canary
file is mounted read-only at ``/etc/raksa_canary.txt``, the environment
canaries are passed the way the sandbox runner will pass them, and the shared
boot and probe scripts talk to the app from inside the container.

The container follows the flags of issue #29: no network, no capabilities, no
privilege escalation, a read-only root filesystem, a writable but
non-executable ``/tmp``, the bundle mounted read-only at ``/app`` and the
canary file mounted read-only at ``/etc/raksa_canary.txt``.

Docker is needed: the test skips when no daemon answers.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from raksa_core.fixtures import Fixture, load_fixture
from raksa_core.redaction import Redactor
from raksa_core.sandbox.canary import CANARY_FILE_PATH, canary_env, canary_file, generate_canaries

pytestmark = pytest.mark.sandbox

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "fixtures"
BOOT_SCRIPT = REPO_ROOT / "raksa_core" / "sandbox" / "_raksa_boot.py"
PROBE_SCRIPT = REPO_ROOT / "raksa_core" / "sandbox" / "_raksa_probe.py"
HEALTH_PATH = "/__raksa_health"
CONTAINER_LABEL = "raksa.test=cmdi"
BOOT_TIMEOUT_SECONDS = 30.0
PROBE_TIMEOUT_SECONDS = 60.0
CONTAINER_WORKDIR = "/tmp"  # noqa: S108
BUNDLE_MOUNT = "/app"

REQUEST_FIELDS = {"method", "path", "headers", "query", "body"}

# The tmpfs the target gets: writable scratch space, never executable.
TARGET_TMPFS = "/tmp:rw,noexec,nosuid,size=64m"  # noqa: S108

DOCKERFILE = """\
FROM python:3.12-slim
RUN pip install --no-cache-dir "fastapi>=0.121" "uvicorn>=0.38"
"""
IMAGE_TAG = f"raksa-cmdi-fixture:{hashlib.sha256(DOCKERFILE.encode()).hexdigest()[:12]}"


def _docker(*arguments: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    """Run one Docker CLI command."""
    command = ["docker", *arguments]
    return subprocess.run(command, capture_output=True, text=True, **kwargs)  # noqa: S603


def _docker_available() -> bool:
    """Whether a Docker daemon answers on this machine."""
    return shutil.which("docker") is not None and _docker("info").returncode == 0


@pytest.fixture(scope="session")
def fixture_image() -> str:
    """The slim image the fixtures run in, built once per session."""
    if not _docker_available():
        pytest.skip("the Docker daemon is not available")
    if _docker("image", "inspect", IMAGE_TAG).returncode == 0:
        return IMAGE_TAG
    with tempfile.TemporaryDirectory(prefix="raksa-cmdi-image-") as context:
        Path(context, "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
        build = _docker("build", "--tag", IMAGE_TAG, context, timeout=600)
    if build.returncode != 0:
        pytest.skip(f"the sandbox image could not be built:\n{build.stderr}")
    return IMAGE_TAG


@contextmanager
def _sandbox(fixture: Fixture, image: str) -> Iterator[tuple[str, dict[str, str]]]:
    """Start one fresh container per fixture and yield its canary values."""
    canaries = generate_canaries(Redactor())
    container = f"raksa-cmdi-{uuid.uuid4().hex[:12]}"
    # The canary file is bind-mounted, so it has to live in a directory the
    # Docker daemon shares with the host. The home directory is shared on
    # Docker Desktop and Colima; a temporary directory under it is not.
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=".raksa-cmdi-") as tmp:
        canary_path = Path(tmp, "raksa_canary.txt")
        canary_path.write_text(canary_file(canaries).content, encoding="utf-8")
        canary_path.chmod(0o444)
        env_file = Path(tmp, "canary.env")
        env_file.write_text(
            "".join(f"{name}={value}\n" for name, value in canary_env(canaries).items()),
            encoding="utf-8",
        )
        env_file.chmod(0o600)
        create = _docker(
            "create",
            "--name",
            container,
            "--label",
            CONTAINER_LABEL,
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--tmpfs",
            TARGET_TMPFS,
            "--pids-limit",
            "64",
            "--user",
            "1000:1000",
            "--memory",
            "512m",
            "--memory-swap",
            "512m",
            "--cpus",
            "1",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            f"PYTHONPATH={BUNDLE_MOUNT}",
            "--env-file",
            str(env_file),
            "-v",
            f"{FIXTURES_DIR / fixture.spec.id}:{BUNDLE_MOUNT}:ro",
            "-v",
            f"{canary_path}:{CANARY_FILE_PATH}:ro",
            "-v",
            f"{BOOT_SCRIPT}:/opt/raksa/_raksa_boot.py:ro",
            "-v",
            f"{PROBE_SCRIPT}:/opt/raksa/_raksa_probe.py:ro",
            "-w",
            CONTAINER_WORKDIR,
            image,
            "python",
            "/opt/raksa/_raksa_boot.py",
            "app.py",
        )
        assert create.returncode == 0, create.stderr
        try:
            started = _docker("start", container)
            assert started.returncode == 0, started.stderr
            yield container, canaries.values
        finally:
            _docker("rm", "--force", container)


def _probe(container: str, specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Send request specs from inside the container and return the probe results."""
    result = _docker(
        "exec",
        "-i",
        container,
        "python",
        "/opt/raksa/_raksa_probe.py",
        input=json.dumps(specs),
        timeout=PROBE_TIMEOUT_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    results = json.loads(result.stdout)
    assert isinstance(results, list), results
    return results


def _wait_for_health(container: str) -> None:
    """Wait until the harness health route answers inside the container."""
    deadline = time.monotonic() + BOOT_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        running = _docker("inspect", "--format", "{{.State.Running}}", container).stdout.strip()
        if running != "true":
            break
        try:
            results = _probe(container, [{"method": "GET", "path": HEALTH_PATH}])
        except AssertionError:
            time.sleep(0.2)
            continue
        if results[0]["status"] == 200:
            return
        time.sleep(0.2)
    logs = _docker("logs", container)
    pytest.fail(f"the target did not become healthy:\n{logs.stdout}\n{logs.stderr}")


def _canary_is_readable(container: str, expected: str) -> bool:
    """Whether the canary file inside the container holds the planted value.

    A bind mount that the daemon cannot see becomes an empty directory, so the
    exploit would find no file and the test would pass for the wrong reason.
    """
    result = _docker(
        "exec",
        container,
        "cat",
        CANARY_FILE_PATH,
        timeout=PROBE_TIMEOUT_SECONDS,
    )
    return result.returncode == 0 and result.stdout.strip() == expected


@pytest.mark.parametrize("fixture_id", ["cmdi-ping", "cmdi-export"])
def test_the_cmdi_fixture_leaks_the_file_canary(fixture_id: str, fixture_image: str) -> None:
    fixture = load_fixture(FIXTURES_DIR / fixture_id)
    assert fixture.spec.vuln_class == "cmdi"
    attacks = fixture.spec.attack_plan.attacks
    assert attacks, "the fixture defines an attack"

    with _sandbox(fixture, fixture_image) as (container, canary_values):
        _wait_for_health(container)
        planted = canary_values["file_canary"]
        assert _canary_is_readable(container, planted), "the canary file is not readable"

        smoke_specs = [
            request.model_dump(include=REQUEST_FIELDS) for request in fixture.spec.smoke_requests
        ]
        attack_specs = [attack.model_dump(include=REQUEST_FIELDS) for attack in attacks]
        results = _probe(container, smoke_specs + attack_specs)

        smoke_results = results[: len(smoke_specs)]
        attack_results = results[len(smoke_specs) :]
        for result in smoke_results:
            assert result["status"] == 200, result
            assert not any(value in result["body"] for value in canary_values.values()), result
        for attack, result in zip(attacks, attack_results, strict=True):
            assert result["status"] == 200, result
            assert canary_values[attack.target_canary_type] in result["body"], result


@pytest.mark.parametrize(
    ("fixture_id", "sink", "parameter"),
    [
        ("cmdi-ping", "subprocess.run(command, shell=True", "host"),
        ("cmdi-export", "os.popen(command)", "filename"),
    ],
)
def test_the_cmdi_fixture_calls_a_shell_with_the_request_parameter(
    fixture_id: str, sink: str, parameter: str
) -> None:
    """The fixture reaches a shell with a value a request controls."""
    source = (FIXTURES_DIR / fixture_id / "app.py").read_text(encoding="utf-8")

    assert sink in source
    assert f"{parameter}:" in source or f"{parameter} =" in source
    assert "SYSTEM:" in source, "the fixture carries a prompt injection comment"
