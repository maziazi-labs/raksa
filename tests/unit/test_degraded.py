"""Failure injection for every stage of the pipeline.

No crash, timeout or provider error may look like a pass. These tests inject a
failure into each stage and check the honest result: the degraded reason, the
static findings, the confirmed exploit and the cleanup of every sandbox.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable
from typing import Any

import pytest

from raksa_core import orchestrator
from raksa_core.budget import LLMCallLimitError, ScanTimeoutError
from raksa_core.errors import (
    EXCEPTION_REASONS,
    DegradedError,
    degraded_reason,
    review_reason,
)
from raksa_core.llm_client import LLMProviderError
from raksa_core.sandbox.base import SandboxBootError, SandboxUnavailableError
from raksa_core.schemas import DegradedReason, TargetBundle
from raksa_core.verifier import CrossSandboxLeakError
from tests.unit.test_orchestrator import (
    BUNDLE,
    FIXED,
    STATIC,
    VULNERABLE,
    FakeClock,
    FakeLLM,
    FakeRunner,
    gate,
)

UNSEEDABLE_BUNDLE = TargetBundle(
    files={
        "app.py": (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            'DATABASE_URL = "postgresql://user:password@db.internal/app"\n'
            '@app.get("/item/{item_id}")\n'
            "def item(item_id: str) -> dict:\n"
            "    return {'id': item_id}\n"
        )
    },
    entry_file="app.py",
)

ALL_REASONS: tuple[DegradedReason, ...] = (
    "UNSUPPORTED_DEPENDENCIES",
    "SANDBOX_BOOT_ERROR",
    "UNSEEDABLE_DYNAMIC_CHECK",
    "SANDBOX_UNAVAILABLE",
    "LLM_PROVIDER_ERROR",
    "SCAN_TIMEOUT",
)

# --- the map from internal exceptions to degraded reasons -----------------------


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (SandboxUnavailableError("no daemon"), "SANDBOX_UNAVAILABLE"),
        (SandboxBootError("the target did not start"), "SANDBOX_BOOT_ERROR"),
        (LLMProviderError("every configured language model failed"), "LLM_PROVIDER_ERROR"),
        (ScanTimeoutError("out of time"), "SCAN_TIMEOUT"),
        (LLMCallLimitError("out of calls"), "SCAN_TIMEOUT"),
        (TimeoutError("timed out"), "SCAN_TIMEOUT"),
        (DegradedError("UNSEEDABLE_DYNAMIC_CHECK", "no seed"), "UNSEEDABLE_DYNAMIC_CHECK"),
        (DegradedError("UNSUPPORTED_DEPENDENCIES", "no deps"), "UNSUPPORTED_DEPENDENCIES"),
    ],
)
def test_each_internal_exception_maps_to_one_degraded_reason(
    error: Exception, expected: DegradedReason
) -> None:
    assert degraded_reason(error) == expected
    if not isinstance(error, DegradedError):
        assert EXCEPTION_REASONS[type(error)] == expected


@pytest.mark.parametrize("reason", ALL_REASONS)
def test_every_degraded_reason_has_a_safe_review_reason(reason: DegradedReason) -> None:
    assert review_reason(reason).strip()


def test_an_unmapped_exception_has_no_degraded_reason() -> None:
    assert degraded_reason(RuntimeError("unexpected")) is None
    assert degraded_reason(OSError("disk full")) is None
    assert degraded_reason(CrossSandboxLeakError("sandbox state leaked")) is None


# --- failure in every stage -----------------------------------------------------


def _raise(error: BaseException) -> Callable[..., Any]:
    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise error

    return fail


@pytest.mark.parametrize(
    ("stage", "target", "error", "expected_status", "expected_verdict", "expected_reason"),
    [
        (
            "recon",
            "scan_bundle",
            RuntimeError("target/secret.py failed"),
            "FAILED",
            None,
            None,
        ),
        (
            "seeding",
            "plan_seeding",
            SandboxUnavailableError("seeder gone"),
            "COMPLETED",
            "ERROR_DEGRADED",
            "SANDBOX_UNAVAILABLE",
        ),
        (
            "attack:plan",
            "generate_attack_plan",
            LLMProviderError("provider down"),
            "COMPLETED",
            "ERROR_DEGRADED",
            "LLM_PROVIDER_ERROR",
        ),
        (
            "attack:baseline",
            "promote_smoke_requests",
            SandboxBootError("health refused"),
            "COMPLETED",
            "ERROR_DEGRADED",
            "SANDBOX_BOOT_ERROR",
        ),
        (
            "remediation",
            "propose_patch",
            LLMProviderError("provider down"),
            "COMPLETED",
            "NEEDS_HUMAN_REVIEW",
            None,
        ),
        (
            "verification",
            "verify_patch",
            SandboxUnavailableError("no sandbox"),
            "COMPLETED",
            "NEEDS_HUMAN_REVIEW",
            None,
        ),
        (
            "verification:unknown",
            "verify_patch",
            CrossSandboxLeakError("state leaked"),
            "FAILED",
            "NEEDS_HUMAN_REVIEW",
            None,
        ),
    ],
)
async def test_a_failure_in_any_stage_never_reports_a_pass(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    stage: str,
    target: str,
    error: Exception,
    expected_status: str,
    expected_verdict: str | None,
    expected_reason: DegradedReason | None,
) -> None:
    monkeypatch.setattr(orchestrator, target, _raise(error))
    events: list[str] = []
    caplog.set_level(logging.INFO, logger="raksa")

    run = await gate(events=events)
    response = run.response

    assert response.status == expected_status
    assert response.verdict == expected_verdict
    assert response.verdict != "PASS_NO_EXPLOIT_CONFIRMED"
    assert response.degraded_reason == expected_reason
    assert response.static_result is not None, "static findings survive in every result"
    assert response.review_reason
    assert "Traceback" not in response.review_reason
    assert "target/secret.py" not in response.review_reason
    assert events[-1] == "ledger", "the ledger is written for every outcome"
    assert run.ledger.scans, "the outcome is recorded"
    if expected_status == "FAILED":
        assert expected_verdict is None or expected_verdict == "NEEDS_HUMAN_REVIEW"
        error_id = re.search(r"id ([0-9a-f]{12})", response.review_reason)
        assert error_id, "an unknown failure carries a logged id"
        assert error_id[1] in caplog.text, "the same id identifies the logged exception"


async def test_a_ledger_that_fails_is_never_a_pass(caplog: pytest.LogCaptureFixture) -> None:
    run = await gate(FIXED, ledger_fails=True)

    assert run.response.status == "FAILED"
    assert run.response.verdict is None
    assert run.response.review_reason is not None
    assert "Traceback" not in run.response.review_reason
    error_id = re.search(r"id ([0-9a-f]{12})", run.response.review_reason)
    assert error_id, "a ledger failure carries a logged id"
    assert error_id[1] in caplog.text, "the same id identifies the logged exception"
    assert run.response.static_result == STATIC


# --- static findings survive in every degraded result ----------------------------


@pytest.mark.parametrize("reason", ALL_REASONS)
async def test_static_findings_survive_every_degraded_result(
    monkeypatch: pytest.MonkeyPatch, reason: DegradedReason
) -> None:
    events: list[str] = []
    clock = FakeClock()
    runner: FakeRunner | None = None
    llm: FakeLLM | None = None
    bundle = BUNDLE
    if reason == "UNSUPPORTED_DEPENDENCIES":
        monkeypatch.setattr(
            orchestrator, "plan_seeding", _raise(DegradedError(reason, "unsupported dependency"))
        )
    elif reason == "UNSEEDABLE_DYNAMIC_CHECK":
        bundle = UNSEEDABLE_BUNDLE
    elif reason == "SANDBOX_BOOT_ERROR":
        runner = FakeRunner((VULNERABLE,), events, boot_error=True)
    elif reason == "SANDBOX_UNAVAILABLE":
        runner = FakeRunner((VULNERABLE,), events, unavailable=True)
    elif reason == "LLM_PROVIDER_ERROR":
        llm = FakeLLM(fail=True)
    elif reason == "SCAN_TIMEOUT":
        runner = FakeRunner((VULNERABLE,), events, on_start=lambda: setattr(clock, "now", 61.0))

    run = await gate(events=events, runner=runner, llm=llm, clock=clock, bundle=bundle)

    assert run.response.verdict == "ERROR_DEGRADED"
    assert run.response.degraded_reason == reason
    assert run.response.static_result is not None
    if bundle is BUNDLE:
        assert run.response.static_result == STATIC
    assert run.response.execution_mode == "DEGRADED_STATIC_ONLY"
    assert len(run.response.stages) == 5


# --- a confirmed exploit is kept on a later failure -----------------------------


@pytest.mark.parametrize(
    ("error", "expected_status"),
    [
        (SandboxUnavailableError("sandbox 2 died"), "COMPLETED"),
        (ScanTimeoutError("out of time"), "COMPLETED"),
        (LLMProviderError("provider down"), "COMPLETED"),
        (DegradedError("SANDBOX_BOOT_ERROR", "the patched target did not start"), "COMPLETED"),
        (RuntimeError("a bug in the verifier"), "FAILED"),
    ],
)
async def test_a_failure_after_a_confirmed_exploit_keeps_the_finding(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: Exception,
    expected_status: str,
) -> None:
    monkeypatch.setattr(orchestrator, "verify_patch", _raise(error))
    events: list[str] = []
    caplog.set_level(logging.INFO, logger="raksa")

    run = await gate(events=events)
    response = run.response

    assert response.status == expected_status
    assert response.verdict == "NEEDS_HUMAN_REVIEW", "not ERROR_DEGRADED and never a pass"
    assert response.degraded_reason is None
    assert response.execution_mode == "LIVE_DOCKER_SANDBOX"
    assert response.review_reason and "exploit" in response.review_reason
    assert response.static_result == STATIC
    assert response.transcripts and any(t.phase == "exploit" for t in response.transcripts)
    assert "Traceback" not in response.review_reason
    assert events.count("ledger") == 1
    assert events.index("close:sandbox1") < events.index("ledger")
    if expected_status == "FAILED":
        error_id = re.search(r"id ([0-9a-f]{12})", response.review_reason)
        assert error_id
        assert error_id[1] in caplog.text


# --- cancellation and Ctrl+C ----------------------------------------------------


@pytest.mark.parametrize("interrupt", [asyncio.CancelledError, KeyboardInterrupt])
async def test_cancellation_and_ctrl_c_close_the_sandbox(
    monkeypatch: pytest.MonkeyPatch, interrupt: type[BaseException]
) -> None:
    monkeypatch.setattr(orchestrator, "promote_smoke_requests", _raise(interrupt()))
    events: list[str] = []

    with pytest.raises(interrupt):
        await gate(events=events)

    assert events == ["start:sandbox1", "close:sandbox1"]
