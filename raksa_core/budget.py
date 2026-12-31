"""The budget of one scan: time, LLM calls and provider errors.

A scan must end within 60 seconds and 8 LLM calls, whatever the provider or the
target does. `ScanBudget` is the single place that decides whether the pipeline
may take one more step. Every stage asks the budget before it works and reports
what it used afterwards, so a slow provider or a target that never answers ends
the scan instead of hanging it.

Three limits, three typed errors:

* the deadline and the call limit raise `ScanTimeoutError` / `LLMCallLimitError`,
  which both map to the `SCAN_TIMEOUT` degraded reason,
* the consecutive provider errors raise `LLMProviderError`, which maps to
  `LLM_PROVIDER_ERROR`.

The clock is monotonic and replaceable: `time.monotonic` in production, a fake
clock in the tests. Nothing in this module reads the wall clock, so a test can
move time by hand and never waits.

The limits come from `Settings`. The deadline and the call limit are read from
the settings object; the number of consecutive provider errors that end a scan
is a constant of this module, because the settings object of the contract does
not name it yet.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from typing import ClassVar, Final

from raksa_core.schemas import DegradedReason, StageName
from raksa_core.settings import Settings

#: The share of the remaining time that each stage may use.
#:
#: The shares add up to one, so the whole scan is accounted for: nothing runs
#: on time that no stage owns. The remediation and the verification stages run
#: once per patch attempt, so their shares are the pool of the patch phase.
#:
#: The attack share comes from the measured call latency: the live run of #78
#: cut 28 of 70 attack calls at 14.0 s (2.5 s boot + 0.20 * 57.5 s) and measured
#: a 25.4 s p95 end-to-end. 0.40 leaves 23.0 s after that boot for one model
#: call and its probes, including a 20 s call. Recon measured 7 ms and the
#: ledger is a local write, so both give up part of their share to attack.
STAGE_SHARES: Final[Mapping[StageName, float]] = {
    "recon": 0.05,
    "attack": 0.40,
    "remediation": 0.25,
    "verification": 0.25,
    "ledger": 0.05,
}

#: The share of the patch phase that the remediation and the verification
#: stages own together.
PATCH_PHASE_SHARE: Final = STAGE_SHARES["remediation"] + STAGE_SHARES["verification"]

#: The most time the ledger stage keeps for itself, whatever the timeout.
#:
#: The ledger is a local write, so a short scan still fits it: a share of the
#: remaining time gave it 0.10 s of a 2.0 s tail, which is not enough.
LEDGER_RESERVE_MAX_SECONDS: Final = 2.0

#: The share of one attempt window that the remediation stage may use.
#:
#: The verification runs after the remediation inside the same window, so the
#: remediation is capped to leave the verification its own call.
REMEDIATION_ATTEMPT_SHARE: Final = 0.40

#: The shortest window that is still worth starting a patch attempt with.
#:
#: A fresh sandbox boot takes 6 to 10 s, so a window below this floor is spent
#: before the attempt can verify anything.
MIN_ATTEMPT_SECONDS_FLOOR: Final = 10.0

#: The number of consecutive provider errors that ends a scan.
MAX_CONSECUTIVE_PROVIDER_ERRORS: Final = 3

#: A source of elapsed time, in seconds. `time.monotonic` in production.
Clock = Callable[[], float]

__all__ = [
    "LEDGER_RESERVE_MAX_SECONDS",
    "MAX_CONSECUTIVE_PROVIDER_ERRORS",
    "MIN_ATTEMPT_SECONDS_FLOOR",
    "PATCH_PHASE_SHARE",
    "REMEDIATION_ATTEMPT_SHARE",
    "STAGE_SHARES",
    "Clock",
    "LLMCallLimitError",
    "LLMProviderError",
    "ScanBudget",
    "ScanBudgetError",
    "ScanTimeoutError",
]


class ScanBudgetError(RuntimeError):
    """A scan ran out of its budget.

    The `degraded_reason` is the value the scan report carries, so a caller
    never has to know which limit was hit to report the run honestly.
    """

    degraded_reason: ClassVar[DegradedReason] = "SCAN_TIMEOUT"


class ScanTimeoutError(ScanBudgetError):
    """The scan ran out of time.

    `stage` names the stage that ran out of its share, when a stage timeout
    ended the scan. It is None when the deadline of the whole scan was hit.
    """

    def __init__(self, message: str, *, stage: StageName | None = None) -> None:
        super().__init__(message)
        self.stage = stage


class LLMCallLimitError(ScanBudgetError):
    """The scan used every LLM call it was allowed.

    The report says `SCAN_TIMEOUT`: the scan could not finish inside its
    budget, which is the only budget-shaped reason the contract names.
    """


class LLMProviderError(ScanBudgetError):
    """The provider failed too many times in a row."""

    degraded_reason: ClassVar[DegradedReason] = "LLM_PROVIDER_ERROR"


class ScanBudget:
    """The time, call and error budget of one scan.

    The budget starts when it is built: the deadline is the current time plus
    the timeout. Every method that spends something checks the deadline first,
    so a scan that is already over never takes one more step.
    """

    def __init__(
        self,
        *,
        timeout_seconds: float,
        max_llm_calls: int,
        max_patch_attempts: int,
        max_consecutive_provider_errors: int = MAX_CONSECUTIVE_PROVIDER_ERRORS,
        clock: Clock = time.monotonic,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_llm_calls < 0:
            raise ValueError("max_llm_calls must not be negative")
        if max_patch_attempts < 0:
            raise ValueError("max_patch_attempts must not be negative")
        if max_consecutive_provider_errors <= 0:
            raise ValueError("max_consecutive_provider_errors must be positive")

        self._timeout_seconds = float(timeout_seconds)
        self._max_llm_calls = max_llm_calls
        self._max_patch_attempts = max_patch_attempts
        self._max_provider_errors = max_consecutive_provider_errors
        self._clock = clock
        self._started_at = clock()
        self._deadline = self._started_at + self._timeout_seconds

        self._llm_calls = 0
        self._provider_errors = 0
        self._patch_attempts = 0
        self._attempt_window: float | None = None
        self._attempt_started_at: float | None = None

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        max_consecutive_provider_errors: int = MAX_CONSECUTIVE_PROVIDER_ERRORS,
        clock: Clock = time.monotonic,
    ) -> ScanBudget:
        """Build the budget of a scan from the settings of the process."""
        return cls(
            timeout_seconds=settings.total_scan_timeout_seconds,
            max_llm_calls=settings.max_llm_calls,
            max_patch_attempts=settings.max_patch_attempts,
            max_consecutive_provider_errors=max_consecutive_provider_errors,
            clock=clock,
        )

    # --- Time --------------------------------------------------------------

    @property
    def deadline(self) -> float:
        """The monotonic time the scan ends at."""
        return self._deadline

    @property
    def elapsed_seconds(self) -> float:
        """The time the scan has used so far."""
        return max(0.0, self._clock() - self._started_at)

    @property
    def remaining_seconds(self) -> float:
        """The time the scan has left, never below zero."""
        return max(0.0, self._deadline - self._clock())

    def check_time(self) -> None:
        """Raise `ScanTimeoutError` when the scan is out of time."""
        if self.remaining_seconds <= 0:
            raise ScanTimeoutError(
                f"the scan used its whole budget of {self._timeout_seconds:g} seconds"
            )

    # --- Stages ------------------------------------------------------------

    def stage_allotment(self, stage: StageName) -> float:
        """The seconds the stage may use, a share of the remaining time.

        The patch stages run inside a patch attempt, so they share the window
        of that attempt instead of the time of the whole scan: the remediation
        takes a capped share of the window and the verification keeps what is
        left of it, so a slow patch call never starves the verification call.

        The ledger stage keeps a fixed reserve, so its local write fits even
        when the scan is almost out of time.

        No stage may be given more time than the scan has left, so the
        allotment of every stage ends at the deadline of the scan.
        """
        remaining = self.remaining_seconds
        if remaining <= 0:
            return 0.0
        if stage == "ledger":
            reserve = max(self._ledger_reserve_seconds(), STAGE_SHARES["ledger"] * remaining)
            return min(remaining, reserve)
        if (
            stage in ("remediation", "verification")
            and self._attempt_window is not None
            and self._attempt_started_at is not None
        ):
            attempt_left = max(
                0.0, (self._attempt_started_at + self._attempt_window) - self._clock()
            )
            usable = min(attempt_left, max(0.0, remaining - self._ledger_reserve_seconds()))
            if stage == "remediation":
                return min(usable, self._attempt_window * REMEDIATION_ATTEMPT_SHARE)
            return usable
        return min(STAGE_SHARES[stage] * remaining, remaining)

    def stage_deadline(self, stage: StageName) -> float:
        """The monotonic time the stage must be finished by.

        Never later than the deadline of the scan: a stage of a scan that is
        already over its time has no time left at all.
        """
        return min(self._clock() + self.stage_allotment(stage), self._deadline)

    # --- LLM calls ---------------------------------------------------------

    @property
    def llm_calls(self) -> int:
        """The LLM calls the scan has made."""
        return self._llm_calls

    @property
    def llm_calls_left(self) -> int:
        """The LLM calls the scan may still make."""
        return max(0, self._max_llm_calls - self._llm_calls)

    def record_llm_call(self) -> int:
        """Count one LLM call and raise when the scan used all of them."""
        self.check_time()
        if self._llm_calls >= self._max_llm_calls:
            raise LLMCallLimitError(
                f"the scan used all {self._max_llm_calls} LLM calls it was allowed"
            )
        self._llm_calls += 1
        return self._llm_calls

    # --- Provider errors ---------------------------------------------------

    @property
    def consecutive_provider_errors(self) -> int:
        """The provider errors in a row, without a success in between."""
        return self._provider_errors

    def record_provider_error(self) -> int:
        """Count one provider error and raise when too many happened in a row."""
        self.check_time()
        self._provider_errors += 1
        if self._provider_errors >= self._max_provider_errors:
            raise LLMProviderError(f"the provider failed {self._provider_errors} times in a row")
        return self._provider_errors

    def record_provider_success(self) -> None:
        """Forget the provider errors that a success interrupted."""
        self._provider_errors = 0

    # --- Patch attempts ----------------------------------------------------

    @property
    def patch_attempts(self) -> int:
        """The patch attempts the scan has started."""
        return self._patch_attempts

    @property
    def patch_attempts_left(self) -> int:
        """The patch attempts the scan may still start."""
        return max(0, self._max_patch_attempts - self._patch_attempts)

    @property
    def attempt_window_seconds(self) -> float:
        """The seconds one patch attempt may use.

        The window is taken when the attempt starts: it owns every second that
        is left after the ledger reserve, split over the attempts the scan can
        still afford. Reserving it per attempt is what keeps two attempts with
        one fresh sandbox each from fitting by accident: the attempt knows how
        much time it needs before it starts.
        """
        if self._attempt_window is None:
            return 0.0
        return self._attempt_window

    def can_start_patch_attempt(self) -> bool:
        """Tell whether another patch attempt fits in the time that is left.

        False once the scan used every attempt it was allowed, or once the time
        that is left no longer covers the floor of one attempt plus the reserve
        the ledger stage keeps for itself. This is the point where no further
        retry starts.
        """
        if self.patch_attempts_left <= 0:
            return False
        if self.remaining_seconds <= 0:
            return False
        return self.remaining_seconds >= (
            self._min_attempt_seconds() + self._ledger_reserve_seconds()
        )

    def _ledger_reserve_seconds(self) -> float:
        """The time kept aside for the ledger stage.

        The ledger writes the record of the run for every outcome, so a patch
        attempt may never use the time the ledger needs.
        """
        return min(LEDGER_RESERVE_MAX_SECONDS, STAGE_SHARES["ledger"] * self._timeout_seconds)

    def _min_attempt_seconds(self) -> float:
        """The shortest window that is still worth starting an attempt with."""
        return min(MIN_ATTEMPT_SECONDS_FLOOR, 0.20 * self._timeout_seconds)

    def _planned_attempt_window(self) -> float:
        """The window an attempt would get if it started now.

        The pool is every second that is left after the ledger reserve, split
        over the attempts the scan can still afford: a late attempt owns the
        whole pool instead of being split into windows that fall below the
        floor before the attempt can verify anything.
        """
        rem_attempts = self.patch_attempts_left
        if rem_attempts <= 0:
            return 0.0
        patch_pool = max(0.0, self.remaining_seconds - self._ledger_reserve_seconds())
        viable_attempts = min(rem_attempts, max(1, int(patch_pool // self._min_attempt_seconds())))
        return patch_pool / viable_attempts

    def record_patch_attempt(self) -> int:
        """Start a patch attempt and return its number, counting from one.

        The window and the start time of the attempt are taken from the time
        that is left before the attempt is counted, so the attempt owns the
        time it was planned with.

        Raises `ScanTimeoutError` when the attempt does not fit in the time
        that is left, and `ScanBudgetError` when the scan used every attempt.
        """
        self.check_time()
        if self._patch_attempts >= self._max_patch_attempts:
            raise ScanBudgetError(
                f"the scan used all {self._max_patch_attempts} patch attempts it was allowed"
            )
        if not self.can_start_patch_attempt():
            raise ScanTimeoutError("the time that is left is too short for another patch attempt")
        self._attempt_window = self._planned_attempt_window()
        self._attempt_started_at = self._clock()
        self._patch_attempts += 1
        return self._patch_attempts

    def __repr__(self) -> str:
        """The state of the budget, never the details of the scan."""
        return (
            f"ScanBudget(remaining={self.remaining_seconds:.1f}s, "
            f"llm_calls={self._llm_calls}/{self._max_llm_calls}, "
            f"patch_attempts={self._patch_attempts}/{self._max_patch_attempts}, "
            f"provider_errors={self._provider_errors})"
        )
