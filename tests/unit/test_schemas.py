import pytest
from pydantic import ValidationError

from raksa_core.sandbox.base import CanarySet
from raksa_core.schemas import (
    DualOracleResult,
    HttpAttackSpec,
    HttpRequestSpec,
    HttpTranscript,
    ScanResponse,
    SinkInfo,
    TargetBundle,
)


def test_bundle_rejects_an_entry_file_that_is_not_bundled() -> None:
    with pytest.raises(ValidationError, match="entry_file"):
        TargetBundle(files={"main.py": ""}, entry_file="app.py")


def test_contracts_reject_unknown_fields() -> None:
    with pytest.raises(ValidationError, match="extra"):
        HttpAttackSpec.model_validate(
            {
                "vuln_class": "idor",
                "method": "GET",
                "path": "/invoices/2",
                "target_canary_type": "tenant_b",
                "note": "trust me",
            }
        )


def test_degraded_scan_is_consistent() -> None:
    scan = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        execution_mode="DEGRADED_STATIC_ONLY",
        verdict="ERROR_DEGRADED",
        degraded_reason="SANDBOX_UNAVAILABLE",
    )
    assert ScanResponse.model_validate_json(scan.model_dump_json()) == scan


@pytest.mark.parametrize(
    "fields",
    [
        {"execution_mode": "DEGRADED_STATIC_ONLY", "verdict": "PASS_NO_EXPLOIT_CONFIRMED"},
        {"execution_mode": "LIVE_DOCKER_SANDBOX", "verdict": "ERROR_DEGRADED"},
        {"verdict": "PATCHED_VERIFIED", "degraded_reason": "SCAN_TIMEOUT"},
    ],
)
def test_degraded_run_cannot_look_like_a_live_one(fields: dict[str, str]) -> None:
    with pytest.raises(ValidationError, match="must be set together"):
        ScanResponse.model_validate({"scan_id": "s1", "status": "COMPLETED", **fields})


def test_a_scan_can_name_the_daytona_sandbox() -> None:
    scan = ScanResponse(scan_id="s1", status="RUNNING", execution_mode="LIVE_DAYTONA_SANDBOX")
    assert ScanResponse.model_validate_json(scan.model_dump_json()) == scan


def test_canary_values_stay_out_of_repr() -> None:
    assert "hunter2" not in repr(CanarySet(values={"tenant_b": "hunter2"}))


@pytest.mark.parametrize(
    "fields",
    [
        {"values": {}, "extra": "hunter2"},
        {"values": {"tenant_b": ["hunter2"]}},
    ],
)
def test_canary_values_stay_out_of_validation_errors(fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError) as error:
        CanarySet.model_validate(fields)
    assert "hunter2" not in str(error.value)


# --- Evidence fields ---------------------------------------------------------


def _transcript() -> HttpTranscript:
    return HttpTranscript(
        request=HttpRequestSpec(method="GET", path="/invoices/2"),
        status=200,
        headers={"content-type": "application/json"},
        body='{"id": "invoice-2"}',
        phase="exploit",
        vuln_class="idor",
    )


def _sink() -> SinkInfo:
    return SinkInfo(file="app.py", line=42, vuln_class="idor", call="db.execute(query)")


def _passing_oracle() -> DualOracleResult:
    return DualOracleResult(
        boot_ok=True,
        health_status=200,
        exploit_blocked=True,
        canary_leaked=False,
        smoke_tests_passed=True,
        promoted_smoke_count=3,
    )


def test_transcript_carries_the_exploit_proof() -> None:
    scan = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        verdict="BLOCKED_EXPLOIT_CONFIRMED",
        transcripts=[_transcript()],
    )
    assert scan.transcripts[0].phase == "exploit"
    assert scan.transcripts[0].vuln_class == "idor"
    assert ScanResponse.model_validate_json(scan.model_dump_json()) == scan


def test_transcript_rejects_an_unknown_phase() -> None:
    with pytest.raises(ValidationError, match="phase"):
        HttpTranscript(
            request=HttpRequestSpec(method="GET", path="/invoices/2"),
            status=200,
            phase="teardown",
        )


def test_transcript_rejects_an_impossible_status() -> None:
    with pytest.raises(ValidationError, match="status"):
        HttpTranscript(
            request=HttpRequestSpec(method="GET", path="/invoices/2"),
            status=0,
            phase="baseline",
        )


def test_human_review_needs_a_reason() -> None:
    scan = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        verdict="NEEDS_HUMAN_REVIEW",
        review_reason="the sandbox refused to reach the database",
    )
    assert scan.review_reason == "the sandbox refused to reach the database"


def test_human_review_without_a_reason_is_rejected() -> None:
    with pytest.raises(ValidationError, match="review_reason"):
        ScanResponse(scan_id="s1", status="COMPLETED", verdict="NEEDS_HUMAN_REVIEW")


def test_patched_verified_needs_a_diff_and_a_passing_oracle() -> None:
    scan = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        verdict="PATCHED_VERIFIED",
        unified_diff="--- a/app.py\n+++ b/app.py\n",
        oracle_result=_passing_oracle(),
    )
    assert scan.verdict == "PATCHED_VERIFIED"


@pytest.mark.parametrize(
    "fields",
    [
        {"verdict": "NEEDS_HUMAN_REVIEW", "review_reason": "   "},
        {
            "verdict": "PASS_NO_EXPLOIT_CONFIRMED",
            "unresolved_sinks": [_sink()],
            "review_reason": "\n\t",
        },
    ],
)
def test_a_blank_review_reason_is_not_a_reason(fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="review_reason"):
        ScanResponse.model_validate({"scan_id": "s1", "status": "COMPLETED", **fields})


@pytest.mark.parametrize("diff", [None, "", "  \n"])
def test_patched_verified_without_a_diff_is_rejected(diff: str | None) -> None:
    with pytest.raises(ValidationError, match="unified_diff"):
        ScanResponse(
            scan_id="s1",
            status="COMPLETED",
            verdict="PATCHED_VERIFIED",
            unified_diff=diff,
            oracle_result=_passing_oracle(),
        )


def test_patched_verified_without_an_oracle_is_rejected() -> None:
    with pytest.raises(ValidationError, match="oracle_result"):
        ScanResponse(
            scan_id="s1",
            status="COMPLETED",
            verdict="PATCHED_VERIFIED",
            unified_diff="--- a/app.py\n+++ b/app.py\n",
        )


@pytest.mark.parametrize(
    "override",
    [
        {"boot_ok": False},
        {"exploit_blocked": False},
        {"canary_leaked": True},
        {"smoke_tests_passed": False},
    ],
)
def test_patched_verified_with_a_failing_oracle_check_is_rejected(
    override: dict[str, bool],
) -> None:
    oracle = _passing_oracle().model_copy(update=override)
    with pytest.raises(ValidationError, match="oracle check"):
        ScanResponse(
            scan_id="s1",
            status="COMPLETED",
            verdict="PATCHED_VERIFIED",
            unified_diff="--- a/app.py\n+++ b/app.py\n",
            oracle_result=oracle,
        )


def test_a_pass_must_say_why_sinks_stay_open() -> None:
    scan = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        verdict="PASS_NO_EXPLOIT_CONFIRMED",
        unresolved_sinks=[_sink()],
        review_reason="the idor sink is only reachable behind a live session",
    )
    assert len(scan.unresolved_sinks) == 1


def test_a_pass_with_unresolved_sinks_and_no_reason_is_rejected() -> None:
    with pytest.raises(ValidationError, match="unresolved_sinks"):
        ScanResponse(
            scan_id="s1",
            status="COMPLETED",
            verdict="PASS_NO_EXPLOIT_CONFIRMED",
            unresolved_sinks=[_sink()],
        )


def test_a_pass_without_unresolved_sinks_needs_no_reason() -> None:
    scan = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        verdict="PASS_NO_EXPLOIT_CONFIRMED",
    )
    assert scan.unresolved_sinks == []
