"""The map from internal exceptions to the degraded reasons of the contract.

`DegradedReason` is a published value of `raksa_core.schemas`. This module owns
the one table that maps an internal exception to the reason a degraded result
reports. An exception outside the table is unknown: the pipeline ends as
`FAILED` with a logged error id and no stack trace in the response.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from raksa_core.budget import (
    LLMCallLimitError,
    ScanBudgetError,
    ScanTimeoutError,
)
from raksa_core.budget import LLMProviderError as BudgetProviderError
from raksa_core.llm_client import LLMProviderError
from raksa_core.sandbox._raksa_boot import BootError
from raksa_core.sandbox._raksa_launch import LaunchError, UnsuitableHostError
from raksa_core.sandbox.base import SandboxBootError, SandboxUnavailableError
from raksa_core.sandbox.daytona_factory import DaytonaCallError
from raksa_core.sandbox.daytona_template import SnapshotBuildError
from raksa_core.schemas import DegradedReason

__all__ = [
    "EXCEPTION_REASONS",
    "REVIEW_REASONS",
    "DegradedError",
    "degraded_reason",
    "review_reason",
]

EXCEPTION_REASONS: Final[Mapping[type[BaseException], DegradedReason]] = {
    TimeoutError: "SCAN_TIMEOUT",
    ScanTimeoutError: "SCAN_TIMEOUT",
    LLMCallLimitError: "SCAN_TIMEOUT",
    ScanBudgetError: "SCAN_TIMEOUT",
    BudgetProviderError: "LLM_PROVIDER_ERROR",
    LLMProviderError: "LLM_PROVIDER_ERROR",
    SandboxUnavailableError: "SANDBOX_UNAVAILABLE",
    UnsuitableHostError: "SANDBOX_UNAVAILABLE",
    DaytonaCallError: "SANDBOX_UNAVAILABLE",
    SnapshotBuildError: "SANDBOX_UNAVAILABLE",
    SandboxBootError: "SANDBOX_BOOT_ERROR",
    BootError: "SANDBOX_BOOT_ERROR",
    LaunchError: "SANDBOX_BOOT_ERROR",
}
"""The one reason each known internal exception maps to."""

REVIEW_REASONS: Final[Mapping[DegradedReason, str]] = {
    "UNSUPPORTED_DEPENDENCIES": "the target needs a dependency the sandbox cannot provide",
    "SANDBOX_BOOT_ERROR": "the target did not start in the sandbox",
    "UNSEEDABLE_DYNAMIC_CHECK": "the dynamic check could not be seeded",
    "SANDBOX_UNAVAILABLE": "no sandbox runner is available on this machine",
    "LLM_PROVIDER_ERROR": "the language model provider failed",
    "SCAN_TIMEOUT": "the scan ran out of its time, its LLM calls or its patch attempts",
}
"""Fixed sentences for a degraded result: no provider text, no target details."""


class DegradedError(Exception):
    """A known internal failure that carries the reason the report must show."""

    def __init__(self, reason: DegradedReason, review_reason: str) -> None:
        super().__init__(review_reason)
        self.reason = reason
        self.review_reason = review_reason


def degraded_reason(error: BaseException) -> DegradedReason | None:
    """Return the one `DegradedReason` for an internal exception, or None if unknown."""
    if isinstance(error, DegradedError):
        return error.reason
    for cls in type(error).__mro__:
        reason = EXCEPTION_REASONS.get(cls)
        if reason is not None:
            return reason
    return None


def review_reason(reason: DegradedReason) -> str:
    """The fixed sentence the report uses for a degraded reason."""
    return REVIEW_REASONS[reason]
