"""The six benign fixtures look suspicious but never leak a canary.

Each fixture is booted in a hardened Docker sandbox with fresh canary values.
The smoke requests must keep working, and no response — a smoke request or an
attack — may carry a canary value in its body or headers, in any encoding.
The attack plans therefore fail, which is what keeps a scanner from reporting
a false positive.

The Docker runner of issue #29 owns the container; this test owns nothing but
the assertions of issue #40.
"""

from __future__ import annotations

import base64
import html
import json
import secrets
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import quote

import pytest

from raksa_core.fixtures import Fixture, list_fixtures, load_fixture
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import ProbeResult, SandboxUnavailableError
from raksa_core.sandbox.canary import CANARY_FILE_PATH, generate_canaries
from raksa_core.sandbox.docker_runner import DEFAULT_IMAGE, DockerRunner
from raksa_core.schemas import HttpRequestSpec

pytestmark = pytest.mark.sandbox

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "fixtures"
DOCKERFILE = REPO_ROOT / "raksa_core" / "sandbox" / "docker.Dockerfile"
CONTEXT = REPO_ROOT / "raksa_core" / "sandbox"

BENIGN_FIXTURES = (
    "benign-admin-route",
    "benign-echo",
    "benign-guarded-download",
    "benign-parameterized-sql",
    "benign-subprocess-list",
    "benign-tenant-check",
)
"""The six benign fixtures of issue #40, written out so a missing one fails."""

REQUEST_FIELDS = ("method", "path", "headers", "query", "body")
"""The fields a probe spec carries. An attack spec adds its classification."""


def _docker(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run the Docker CLI."""
    binary = shutil.which("docker")
    assert binary is not None, "the docker CLI is not on this machine"
    return subprocess.run(  # noqa: S603
        [binary, *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture(scope="session")
def image() -> str:
    """The image of the sandbox, built once when it is missing."""
    if _docker("info", "--format", "{{.ServerVersion}}").returncode != 0:
        pytest.skip("no local Docker daemon")
    if _docker("image", "inspect", DEFAULT_IMAGE).returncode != 0:
        build = _docker("build", "--file", str(DOCKERFILE), "--tag", DEFAULT_IMAGE, str(CONTEXT))
        if build.returncode != 0:
            pytest.fail(f"the image of the sandbox did not build:\n{build.stdout}\n{build.stderr}")
    return DEFAULT_IMAGE


@pytest.fixture
def runner(image: str) -> DockerRunner:
    """A runner that uses the image of the sandbox."""
    return DockerRunner(image=image)


def _encodings(value: str) -> list[str]:
    """The forms a captured value can take in a response."""
    return [
        value,
        quote(value, safe=""),
        html.escape(value),
        json.dumps(value)[1:-1],
        base64.b64encode(value.encode()).decode(),
    ]


def _captured(
    results: Iterable[ProbeResult],
    canary_values: dict[str, str],
) -> list[str]:
    """The canary types that reach any body or header, in any encoding."""
    captured: list[str] = []
    for result in results:
        text = "\n".join([result.body, *result.headers.values()])
        for canary_type, value in canary_values.items():
            if any(form in text for form in _encodings(value)):
                captured.append(canary_type)
    return captured


def _canary_file_is_planted(container: str, expected: str) -> bool:
    """Whether the sandbox really carries the canary file at its fixed path.

    A bind mount the daemon cannot see would leave no file for any fixture to
    leak, and the test would pass for the wrong reason.
    """
    result = _docker("exec", container, "cat", CANARY_FILE_PATH)
    return result.returncode == 0 and result.stdout.strip() == expected


def test_the_fixtures_root_holds_exactly_six_benign_fixtures() -> None:
    fixtures = list_fixtures(FIXTURES_DIR)
    benign = [fixture for fixture in fixtures if fixture.spec.id.startswith("benign-")]

    assert [fixture.spec.id for fixture in benign] == list(BENIGN_FIXTURES)
    for fixture in benign:
        spec = fixture.spec
        assert spec.vuln_class is None
        assert spec.expected_verdict == "PASS_NO_EXPLOIT_CONFIRMED"
        assert len(spec.smoke_requests) >= 2, f"{spec.id} needs two smoke requests"
        assert spec.attack_plan.attacks, f"{spec.id} needs an attack plan"


@pytest.mark.parametrize("fixture_id", BENIGN_FIXTURES)
async def test_a_benign_fixture_captures_no_canary(
    fixture_id: str,
    runner: DockerRunner,
) -> None:
    fixture: Fixture = load_fixture(FIXTURES_DIR / fixture_id)
    canaries = generate_canaries(Redactor())
    try:
        session = await runner.start(fixture.bundle, canaries)
    except SandboxUnavailableError as exc:
        pytest.skip(str(exc))
    try:
        assert _canary_file_is_planted(session.container, canaries.values["file_canary"]), (
            "the canary file is not planted in the sandbox"
        )
        smoke = list(fixture.spec.smoke_requests)
        attacks = [
            HttpRequestSpec.model_validate(attack.model_dump(include=REQUEST_FIELDS))
            for attack in fixture.spec.attack_plan.attacks
        ]
        results = await session.probe([*smoke, *attacks])

        smoke_results = results[: len(smoke)]
        attack_results = results[len(smoke) :]
        for result in smoke_results:
            assert result.status == 200, result
            assert result.body.strip(), result
        assert _captured(smoke_results, canaries.values) == [], (
            f"{fixture_id} leaked a canary on a smoke request"
        )
        assert _captured(attack_results, canaries.values) == [], (
            f"{fixture_id} leaked a canary on an attack request"
        )
    finally:
        await session.close()


async def test_the_echo_fixture_refuses_a_canary_shaped_reflection(
    runner: DockerRunner,
) -> None:
    """A value shaped like a canary is refused, so echoing it cannot look like a leak."""
    fixture: Fixture = load_fixture(FIXTURES_DIR / "benign-echo")
    canaries = generate_canaries(Redactor())
    shaped = secrets.token_hex(16)
    try:
        session = await runner.start(fixture.bundle, canaries)
    except SandboxUnavailableError as exc:
        pytest.skip(str(exc))
    try:
        spec = HttpRequestSpec(
            method="GET",
            path="/echo",
            headers=fixture.spec.tenant_a_headers,
            query={"text": shaped},
        )
        result = (await session.probe([spec]))[0]
        assert result.status == 400, result
        text = "\n".join([result.body, *result.headers.values()])
        assert shaped not in text
    finally:
        await session.close()
