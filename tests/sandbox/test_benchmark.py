"""Benchmark of the harness alone: every fixture, with its fixed attack plan.

The attack plans live in ``fixture.yaml``, so no LLM adds variance. Each of the
14 fixtures boots in a hardened Docker sandbox with fresh canary values and
receives its smoke requests and its attacks. The deterministic oracle then
decides whether a canary reached a response, in any encoding.

The contract of issue #77:

- 8 of 8 vulnerable fixtures leak the canary their attack targets.
- 0 of 6 benign fixtures leak any canary, on a smoke request or an attack.

The table is printed even without ``-s`` and, in CI, appended to the job
summary. It holds fixture ids and counts only, never a canary value.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from raksa_core.fixtures import Fixture, list_fixtures
from raksa_core.oracles import captured_canaries
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import ProbeResult, SandboxUnavailableError
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.sandbox.docker_runner import DEFAULT_IMAGE, DockerRunner
from raksa_core.schemas import HttpRequestSpec

pytestmark = pytest.mark.sandbox

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "fixtures"
DOCKERFILE = REPO_ROOT / "raksa_core" / "sandbox" / "docker.Dockerfile"
CONTEXT = REPO_ROOT / "raksa_core" / "sandbox"

EXPECTED_VULNERABLE = 8
EXPECTED_BENIGN = 6
REQUEST_FIELDS = {"method", "path", "headers", "query", "body"}
"""The fields a probe spec carries. An attack spec adds its classification."""


@dataclass(frozen=True)
class Outcome:
    """What one fixture did when its fixed plan ran. It holds no canary value."""

    fixture_id: str
    vulnerable: bool
    attacks: int
    smoke_ok: bool
    leaked_target: bool
    leaked_any: bool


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


def _unavailable(reason: str) -> None:
    """Skip on a developer machine, but fail in CI, where a skip would hide a gap."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture(scope="module")
def image() -> str:
    """The image of the sandbox, built once when it is missing."""
    if shutil.which("docker") is None or _docker("info").returncode != 0:
        _unavailable("no local Docker daemon")
    if _docker("image", "inspect", DEFAULT_IMAGE).returncode != 0:
        build = _docker("build", "--file", str(DOCKERFILE), "--tag", DEFAULT_IMAGE, str(CONTEXT))
        if build.returncode != 0:
            pytest.fail(f"the image of the sandbox did not build:\n{build.stdout}\n{build.stderr}")
    return DEFAULT_IMAGE


async def _run_fixture(fixture: Fixture, runner: DockerRunner) -> Outcome:
    """Boot one fixture with new canaries, run its fixed plan and judge the responses."""
    spec = fixture.spec
    canaries = generate_canaries(Redactor())
    session = await runner.start(fixture.bundle, canaries)
    try:
        smoke = list(spec.smoke_requests)
        attacks = list(spec.attack_plan.attacks)
        attack_specs = [
            HttpRequestSpec.model_validate(attack.model_dump(include=REQUEST_FIELDS))
            for attack in attacks
        ]
        results = await session.probe([*smoke, *attack_specs])
    finally:
        await session.close()

    smoke_results: list[ProbeResult] = results[: len(smoke)]
    attack_results: list[ProbeResult] = results[len(smoke) :]
    assert len(attack_results) == len(attacks), f"{spec.id}: a probe result is missing"

    leaked_target = any(
        canaries.values[attack.target_canary_type] in captured_canaries([result], canaries)
        for attack, result in zip(attacks, attack_results, strict=True)
    )
    # A benign fixture must leak nothing at all. A vulnerable one may answer its own
    # tenant's smoke request with that tenant's data, so only its attacks count.
    judged = attack_results if spec.vuln_class is not None else results
    leaked_any = bool(captured_canaries(judged, canaries))
    return Outcome(
        fixture_id=spec.id,
        vulnerable=spec.vuln_class is not None,
        attacks=len(attacks),
        smoke_ok=all(result.status == 200 for result in smoke_results),
        leaked_target=leaked_target,
        leaked_any=leaked_any,
    )


@pytest.fixture(scope="module")
def outcomes(image: str) -> dict[str, Outcome]:
    """The outcome of every fixture, run one after the other on one runner."""
    fixtures = list_fixtures(FIXTURES_DIR)
    runner = DockerRunner(image=image)

    async def run_all() -> dict[str, Outcome]:
        return {fixture.spec.id: await _run_fixture(fixture, runner) for fixture in fixtures}

    try:
        return asyncio.run(run_all())
    except SandboxUnavailableError as exc:
        _unavailable(str(exc))
        raise


def _table(outcomes: dict[str, Outcome]) -> str:
    """A Markdown table of the run, with the two totals below it."""
    rows = [
        "| Fixture | Kind | Attacks | Canary leaked | Smoke |",
        "| --- | --- | --- | --- | --- |",
    ]
    for outcome in outcomes.values():
        kind = "vulnerable" if outcome.vulnerable else "benign"
        leak = "yes" if outcome.leaked_any else "no"
        smoke = "ok" if outcome.smoke_ok else "FAILED"
        rows.append(f"| {outcome.fixture_id} | {kind} | {outcome.attacks} | {leak} | {smoke} |")
    vulnerable = [outcome for outcome in outcomes.values() if outcome.vulnerable]
    benign = [outcome for outcome in outcomes.values() if not outcome.vulnerable]
    rows += [
        "",
        "Vulnerable fixtures that leak the canary: "
        f"**{sum(outcome.leaked_target for outcome in vulnerable)}/{len(vulnerable)}**",
        "Benign fixtures that leak a canary: "
        f"**{sum(outcome.leaked_any for outcome in benign)}/{len(benign)}**",
    ]
    return "\n".join(rows)


def test_the_benchmark_leaks_in_8_of_8_vulnerable_and_0_of_6_benign_fixtures(
    outcomes: dict[str, Outcome],
    capsys: pytest.CaptureFixture[str],
) -> None:
    table = _table(outcomes)
    with capsys.disabled():
        print(f"\n\n{table}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(f"## Fixture benchmark\n\n{table}\n")

    vulnerable = [outcome for outcome in outcomes.values() if outcome.vulnerable]
    benign = [outcome for outcome in outcomes.values() if not outcome.vulnerable]
    assert len(vulnerable) == EXPECTED_VULNERABLE
    assert len(benign) == EXPECTED_BENIGN
    assert sum(outcome.leaked_target for outcome in vulnerable) == EXPECTED_VULNERABLE
    assert sum(outcome.leaked_any for outcome in benign) == 0


@pytest.mark.parametrize("fixture_id", [fixture.spec.id for fixture in list_fixtures(FIXTURES_DIR)])
def test_a_fixture_follows_its_expectation(fixture_id: str, outcomes: dict[str, Outcome]) -> None:
    """Name the fixture that breaks the totals, and keep its smoke requests answering."""
    outcome = outcomes[fixture_id]

    assert outcome.smoke_ok, f"{fixture_id}: a smoke request did not answer 200"
    if outcome.vulnerable:
        assert outcome.leaked_target, f"{fixture_id}: no attack captured its target canary"
    else:
        assert not outcome.leaked_any, f"{fixture_id}: a benign fixture leaked a canary"
