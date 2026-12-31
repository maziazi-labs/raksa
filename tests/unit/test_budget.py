"""The budget of a scan: time, LLM calls and provider errors."""

from __future__ import annotations

import pytest

from raksa_core.budget import (
    LEDGER_RESERVE_MAX_SECONDS,
    MAX_CONSECUTIVE_PROVIDER_ERRORS,
    MIN_ATTEMPT_SECONDS_FLOOR,
    PATCH_PHASE_SHARE,
    REMEDIATION_ATTEMPT_SHARE,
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
    assert pytest.approx(0.50) == PATCH_PHASE_SHARE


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

    # The pool is the whole scan minus the ledger reserve, split over the
    # attempts the scan planned.
    assert window == pytest.approx((TIMEOUT - LEDGER_RESERVE_MAX_SECONDS) / MAX_ATTEMPTS)
    # The remediation is capped to its share of the window, so the verification
    # keeps the rest of the attempt for its own sandbox and call.
    assert budget.stage_allotment("remediation") == pytest.approx(
        window * REMEDIATION_ATTEMPT_SHARE
    )
    assert budget.stage_allotment("verification") == pytest.approx(window)


def test_the_attempt_window_is_zero_before_the_first_attempt_starts() -> None:
    budget = _budget(FakeClock())

    assert budget.attempt_window_seconds == 0.0

    budget.record_patch_attempt()
    assert budget.attempt_window_seconds > 0


def test_no_further_retry_starts_when_the_time_is_too_short() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()
    clock.advance(budget.attempt_window_seconds)

    # The first attempt used its window and left enough for a second one.
    assert budget.can_start_patch_attempt()

    # The attempt overran its window: the time that is left is now shorter
    # than one attempt needs, so no further retry starts.
    clock.advance(20)
    assert 0 < budget.remaining_seconds < budget.attempt_window_seconds
    assert not budget.can_start_patch_attempt()

    with pytest.raises(ScanTimeoutError):
        budget.record_patch_attempt()


def test_a_patch_attempt_never_eats_the_time_the_ledger_needs() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()
    # The time that is left still covers the floor of one attempt, but not the
    # floor plus the reserve the ledger keeps for itself.
    clock.advance(TIMEOUT - MIN_ATTEMPT_SECONDS_FLOOR - 1.5)

    assert budget.remaining_seconds >= MIN_ATTEMPT_SECONDS_FLOOR
    assert not budget.can_start_patch_attempt()
    assert budget.stage_allotment("ledger") > 0


def test_the_patch_window_of_a_sixty_second_scan_fits_a_sandbox_boot() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(17)
    budget.record_patch_attempt()

    # 43 s left, 2 s kept for the ledger: the pool of 41 s over two attempts.
    assert budget.attempt_window_seconds == pytest.approx(20.5)
    assert budget.stage_allotment("remediation") == pytest.approx(8.2)

    clock.advance(4.0)  # the remediation call
    assert budget.stage_allotment("verification") == pytest.approx(16.5)


def test_the_patch_window_of_a_hundred_and_twenty_second_scan_fits_a_live_run() -> None:
    clock = FakeClock()
    budget = _budget(clock, timeout_seconds=120)

    clock.advance(17)
    budget.record_patch_attempt()

    # 103 s left, 2 s kept for the ledger: the pool of 101 s over two attempts.
    assert budget.attempt_window_seconds == pytest.approx(50.5)


def test_an_early_attempt_hands_the_whole_pool_to_the_next_attempt() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    budget.record_patch_attempt()
    clock.advance(27)  # the first attempt finished early
    budget.record_patch_attempt()

    # 33 s left, 2 s kept for the ledger, and the last attempt owns all of it.
    assert budget.attempt_window_seconds == pytest.approx(31.0)


def test_a_late_attempt_is_not_split_below_the_floor() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(45)
    budget.record_patch_attempt()

    # 15 s left, 2 s kept for the ledger: 13 s cannot fund two 10 s attempts.
    assert budget.attempt_window_seconds == pytest.approx(13.0)


def test_the_attempts_fit_the_pool_without_a_doomed_window() -> None:
    clock = FakeClock()
    budget = _budget(clock, max_patch_attempts=3)

    clock.advance(34)
    budget.record_patch_attempt()

    # 26 s left, 2 s kept for the ledger: the pool of 24 s funds two 12 s
    # attempts, not three 8 s windows below the floor.
    assert budget.attempt_window_seconds == pytest.approx(12.0)


def test_a_two_second_tail_refuses_another_attempt_and_keeps_the_ledger_time() -> None:
    clock = FakeClock()
    budget = _budget(clock)

    clock.advance(TIMEOUT - 2.0)

    with pytest.raises(ScanTimeoutError):
        budget.record_patch_attempt()

    assert budget.stage_allotment("ledger") == pytest.approx(2.0)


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
