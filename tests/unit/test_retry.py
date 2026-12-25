"""The retry of a failed patch: at most two attempts with concrete feedback.

The fake application stands in for the `idor-invoice` fixture, as in
`tests/unit/test_orchestrator.py`. Here the focus is what happens after the
first patch fails: the feedback the model gets, the cap on attempts, the time
check before an attempt, and the unverified diff left for a human.
"""

from __future__ import annotations

from raksa_core.baseline import BaselineResult, PromotedSmoke
from raksa_core.orchestrator import _feedback
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import CanarySet, ProbeResult, SandboxBootError, SandboxSession
from raksa_core.schemas import (
    DualOracleResult,
    HttpRequestSpec,
    TargetBundle,
)
from raksa_core.settings import Settings
from tests.unit.test_orchestrator import (
    FIXED,
    TENANT_B,
    VULNERABLE,
    FakeClock,
    FakeLLM,
    FakeRunner,
    cosmetic,
    fix,
    gate,
    statuses,
)


def _canary_values(runner: FakeRunner) -> list[str]:
    return [value for canaries in runner.canaries for value in canaries.values.values()]


def _no_secret_in(values: list[str], text: str) -> None:
    for value in values:
        assert value not in text


async def test_a_second_attempt_with_feedback_verifies_the_fix() -> None:
    llm = FakeLLM([cosmetic(), fix()])

    run = await gate(VULNERABLE, VULNERABLE, FIXED, llm=llm)

    assert run.response.verdict == "PATCHED_VERIFIED", run.response.review_reason
    assert len(run.runner.sessions) == 3, "sandbox 1 and one fresh sandbox per attempt"
    canaries = [tuple(sorted(canaries.values.values())) for canaries in run.runner.canaries]
    assert len(set(canaries)) == 3, "every sandbox got new canary values"
    assert len(llm.prompts) == 3, "the attack plan and two patch prompts"

    feedback = llm.prompts[2]
    assert "The last patch failed" in feedback
    assert "failed check" in feedback
    assert "exploit request 0 still reads a secret" in feedback
    assert "GET /invoices/2" in feedback, "the failing request is named"
    assert "expected" in feedback and "status < 500" in feedback
    assert "actual" in feedback and "status 200" in feedback
    _no_secret_in(_canary_values(run.runner), feedback)
    assert TENANT_B["Authorization"] not in feedback


async def test_two_failures_leave_an_unverified_diff_and_the_proof() -> None:
    llm = FakeLLM([cosmetic(), cosmetic()])
    settings = Settings(_env_file=None, max_patch_attempts=5)

    run = await gate(VULNERABLE, VULNERABLE, VULNERABLE, llm=llm, settings=settings)

    response = run.response
    assert response.verdict == "NEEDS_HUMAN_REVIEW"
    assert response.review_reason is not None
    assert "unverified" in response.review_reason.lower()
    assert response.unified_diff and "missing" in response.unified_diff
    assert response.impact_card is None, "an unverified diff carries no verified impact card"
    assert response.oracle_result is not None
    assert response.oracle_result.canary_leaked
    assert any(trace.phase == "exploit" for trace in response.transcripts), "the proof survives"
    assert len(run.runner.sessions) == 3, "at most two patch attempts, whatever the settings"
    assert len(llm.prompts) == 3, "the attack plan and two patch prompts"
    assert statuses(response)["verification"] == "FAILED"
    values = _canary_values(run.runner)
    for prompt in llm.prompts:
        _no_secret_in(values, prompt)
    _no_secret_in(values, response.review_reason or "")


async def test_no_attempt_starts_when_the_time_left_cannot_finish_it() -> None:
    clock = FakeClock()
    events: list[str] = []
    runner = FakeRunner((VULNERABLE, VULNERABLE), events)

    def slow_second_sandbox() -> None:
        if len(runner.sessions) == 1:
            clock.now = 50.0

    runner._on_start = slow_second_sandbox
    llm = FakeLLM([cosmetic(), fix()])

    run = await gate(clock=clock, runner=runner, events=events, llm=llm)

    response = run.response
    assert response.verdict == "NEEDS_HUMAN_REVIEW"
    assert response.review_reason is not None
    assert "time" in response.review_reason
    assert "unverified" in response.review_reason.lower()
    assert response.unified_diff, "the one attempted diff is still offered, unverified"
    assert any(trace.phase == "exploit" for trace in response.transcripts)
    assert len(runner.sessions) == 2, "no second patch attempt started"
    assert len(llm.prompts) == 2, "the attack plan and the first patch only"
    assert events[-1] == "ledger"


def test_smoke_feedback_names_the_request_and_both_statuses() -> None:
    request = HttpRequestSpec(method="GET", path="/invoices/1", headers=TENANT_B)
    baseline = BaselineResult(
        promoted=(
            PromotedSmoke(
                request=request, response=ProbeResult(request=request, status=200, body='{"id":1}')
            ),
        )
    )
    observed = [ProbeResult(request=request, status=404, body='{"detail":"not found"}')]
    oracle = DualOracleResult(
        boot_ok=True,
        health_status=200,
        exploit_blocked=True,
        canary_leaked=False,
        smoke_tests_passed=False,
        promoted_smoke_count=1,
        failure_reason="benign request 0 no longer behaves as it did before the patch",
    )

    feedback = _feedback(oracle, observed, (), baseline, None, Redactor())

    assert "failed check" in feedback
    assert "GET /invoices/1" in feedback
    assert "expected" in feedback and "status 200" in feedback
    assert "actual" in feedback and "status 404" in feedback


class _BootFailsOnSecondAttempt(FakeRunner):
    """The first patched sandbox runs; the second one cannot start the target."""

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> SandboxSession:
        if len(self.sessions) == 2:
            raise SandboxBootError("the patched application did not start")
        return await super().start(bundle, canaries)


async def test_the_failure_reason_belongs_to_the_best_diff() -> None:
    events: list[str] = []
    runner = _BootFailsOnSecondAttempt((VULNERABLE, VULNERABLE), events)

    run = await gate(runner=runner, events=events, llm=FakeLLM([cosmetic(), fix()]))

    response = run.response
    assert response.verdict == "NEEDS_HUMAN_REVIEW"
    assert response.unified_diff and "missing" in response.unified_diff
    assert response.oracle_result is not None
    assert response.oracle_result.canary_leaked
    assert response.review_reason is not None
    assert "exploit request 0 still reads a secret" in response.review_reason
    assert "GET /invoices/2" in response.review_reason
    assert "did not start" not in response.review_reason
