"""The budget of a scan: time, LLM calls and provider errors."""

from __future__ import annotations

import pytest

from raksa_core.budget import (
    MAX_CONSECUTIVE_PROVIDER_ERRORS,
    PATCH_PHASE_SHARE,
    STAGE_SHARES,
    LLMCallLimitError,
    LLMProviderError,
    ScanBudget,
    ScanBudgetError,
    ScanTimeoutError,
)
from raksa_core.settings import Settings

TIMEOUT = 60
MAX_CALLS = 8
MAX_ATTEMPTS = 2


class FakeClock:
    """A monotonic clock the test moves by hand."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _budget(
    clock: FakeClock,
    *,
    timeout_seconds: int = TIMEOUT,
    max_llm_calls: int = MAX_CALLS,
    max_patch_attempts: int = MAX_ATTEMPTS,
) -> ScanBudget:
    return ScanBudget(
        timeout_seconds=timeout_seconds,
        max_llm_calls=max_llm_calls,
        max_patch_attempts=max_patch_attempts,
        clock=clock,
    )


def test_the_limits_come_from_the_settings() -> None:
    settings = Settings(_env_file=None)

    budget = ScanBudget.from_settings(settings, clock=FakeClock())

    assert budget.deadline == settings.total_scan_timeout_seconds
    assert budget.llm_calls_left == settings.max_llm_calls
    assert budget.patch_attempts_left == settings.max_patch_attempts


def test_the_deadline_is_measured_with_the_clock_the_test_replaces() -> None:
    clock = FakeClock()

    budget = _budget(clock)

    assert budget.remaining_seconds == TIMEOUT
    clock.advance(10)
    assert budget.remaining_seconds == TIMEOUT - 10
    assert budget.elapsed_seconds == 10


def test_a_scan_that_overruns_its_time_ends() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(TIMEOUT - 1)
    budget.check_time()

    clock.advance(1)
    with pytest.raises(ScanTimeoutError) as failure:
        budget.check_time()

    assert failure.value.degraded_reason == "SCAN_TIMEOUT"


def test_a_step_that_would_run_past_the_deadline_is_refused() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(TIMEOUT + 1)

    with pytest.raises(ScanTimeoutError):
        budget.record_llm_call()


def test_the_llm_call_limit_ends_the_scan() -> None:
    budget = _budget(FakeClock())

    for _ in range(MAX_CALLS):
        budget.record_llm_call()

    assert budget.llm_calls == MAX_CALLS
    assert budget.llm_calls_left == 0

    with pytest.raises(LLMCallLimitError) as failure:
        budget.record_llm_call()

    assert failure.value.degraded_reason == "SCAN_TIMEOUT"


def test_three_provider_errors_in_a_row_end_the_scan() -> None:
    budget = _budget(FakeClock())

    budget.record_provider_error()
    budget.record_provider_error()

    with pytest.raises(LLMProviderError) as failure:
        budget.record_provider_error()

    assert failure.value.degraded_reason == "LLM_PROVIDER_ERROR"
    assert budget.consecutive_provider_errors == MAX_CONSECUTIVE_PROVIDER_ERRORS


def test_a_success_forgets_the_provider_errors_before_it() -> None:
    budget = _budget(FakeClock())

    budget.record_provider_error()
    budget.record_provider_error()
    budget.record_provider_success()

    assert budget.consecutive_provider_errors == 0
    budget.record_provider_error()
    assert budget.consecutive_provider_errors == 1


def test_every_stage_gets_a_share_of_the_remaining_time() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(20)
    remaining = budget.remaining_seconds

    for stage, share in STAGE_SHARES.items():
        assert budget.stage_allotment(stage) == pytest.approx(share * remaining)


def test_the_stages_own_the_whole_budget() -> None:
    assert sum(STAGE_SHARES.values()) == pytest.approx(1.0)


def test_a_stage_has_its_own_deadline() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(5)

    assert budget.stage_deadline("recon") == pytest.approx(
        5 + STAGE_SHARES["recon"] * (TIMEOUT - 5)
    )


def test_the_attack_stage_finishes_a_twenty_second_call_after_a_boot() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(2.5)  # the sandbox boot
    deadline = budget.stage_deadline("attack")
    assert budget.stage_allotment("attack") >= 20.0

    clock.advance(20.0)  # one model call

    assert clock.now <= deadline, "the attack stage deadline covers the call"
    assert budget.remaining_seconds > 0, "the later stages still have time"


def test_no_stage_is_given_more_time_than_the_scan_has_left() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()

    for elapsed in (0, 20, 59, 60, 75):
        clock.now = elapsed
        for stage in STAGE_SHARES:
            assert budget.stage_deadline(stage) <= budget.deadline
            assert budget.stage_allotment(stage) <= budget.remaining_seconds


def test_a_stage_gets_nothing_after_the_scan_ran_out_of_time() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()
    clock.advance(TIMEOUT + 15)

    for stage in STAGE_SHARES:
        assert budget.stage_allotment(stage) == 0
        assert budget.stage_deadline(stage) <= budget.deadline


def test_two_patch_attempts_with_a_fresh_sandbox_each_are_reserved() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()
    window = budget.attempt_window_seconds

    assert window == pytest.approx(PATCH_PHASE_SHARE * TIMEOUT / MAX_ATTEMPTS)
    # Each attempt splits its own window between the two patch stages.
    assert budget.stage_allotment("remediation") + budget.stage_allotment("verification") == (
        pytest.approx(window)
    )
    # Over the planned attempts each stage still owns its share of the time
    # the patch phase started with.
    assert 2 * budget.stage_allotment("remediation") == pytest.approx(
        STAGE_SHARES["remediation"] * TIMEOUT
    )
    assert 2 * budget.stage_allotment("verification") == pytest.approx(
        STAGE_SHARES["verification"] * TIMEOUT
    )


def test_no_further_retry_starts_when_the_time_is_too_short() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()
    clock.advance(budget.attempt_window_seconds)

    # The first attempt used its window and left enough for a second one.
    assert budget.can_start_patch_attempt()

    # The attempt overran its window: the time that is left is now shorter
    # than one attempt needs, so no further retry starts.
    clock.advance(TIMEOUT - budget.attempt_window_seconds - budget.attempt_window_seconds / 2)
    assert 0 < budget.remaining_seconds < budget.attempt_window_seconds
    assert not budget.can_start_patch_attempt()

    with pytest.raises(ScanTimeoutError):
        budget.record_patch_attempt()


def test_a_patch_attempt_never_eats_the_time_the_ledger_needs() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()
    window = budget.attempt_window_seconds
    # The time that is left still covers the window of one attempt, but not
    # the window plus the share the ledger keeps for itself.
    clock.advance(TIMEOUT - window - 0.5)

    assert budget.remaining_seconds >= window
    assert not budget.can_start_patch_attempt()
    assert budget.stage_allotment("ledger") > 0


def test_the_scan_stops_after_the_allowed_patch_attempts() -> None:
    budget = _budget(FakeClock())

    budget.record_patch_attempt()
    budget.record_patch_attempt()

    assert budget.patch_attempts == MAX_ATTEMPTS
    assert not budget.can_start_patch_attempt()

    with pytest.raises(ScanBudgetError):
        budget.record_patch_attempt()


def test_a_budget_without_patch_attempts_never_starts_one() -> None:
    budget = _budget(FakeClock(), max_patch_attempts=0)

    assert not budget.can_start_patch_attempt()

    with pytest.raises(ScanBudgetError):
        budget.record_patch_attempt()


def test_every_budget_error_carries_a_degraded_reason() -> None:
    assert ScanTimeoutError("x").degraded_reason == "SCAN_TIMEOUT"
    assert LLMCallLimitError("x").degraded_reason == "SCAN_TIMEOUT"
    assert LLMProviderError("x").degraded_reason == "LLM_PROVIDER_ERROR"
    assert issubclass(ScanTimeoutError, ScanBudgetError)
    assert issubclass(LLMCallLimitError, ScanBudgetError)
    assert issubclass(LLMProviderError, ScanBudgetError)


def test_the_budget_never_reveals_more_than_its_state() -> None:
    budget = _budget(FakeClock())

    text = repr(budget)

    assert "llm_calls=0/8" in text
    assert "patch_attempts=0/2" in text
