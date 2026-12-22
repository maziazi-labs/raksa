import pytest
from pydantic import ValidationError

from raksa_core.sandbox.base import CanarySet
from raksa_core.schemas import HttpAttackSpec, ScanResponse, TargetBundle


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
