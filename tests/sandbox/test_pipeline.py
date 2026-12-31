"""The pipeline reaches PATCHED_VERIFIED on `idor-invoice` in real Docker sandboxes.

The language model is replaced by a recording: the attack plan is the one of the
fixture, and the patch is a fix written by hand once. Everything else is real:
recon, the guard, the baseline, the variants, two Docker sandboxes with their own
canary values, the lint, the oracles and the verifier. The ledger is a list.

Docker is needed: the tests skip when no daemon answers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from raksa_core.fixtures import load_fixture
from raksa_core.llm_client import LLMCompletion
from raksa_core.orchestrator import run_gate
from raksa_core.redaction import CANARY_CAPTURED
from raksa_core.sandbox.docker_runner import DockerRunner
from raksa_core.schemas import (
    AttackPlan,
    HttpRequestSpec,
    ImpactCard,
    PatchProposal,
    ScanResponse,
    SearchReplaceEdit,
)
from raksa_core.settings import Settings
from raksa_core.verifier import OwnerRead
from tests.sandbox.test_docker_runner import image  # noqa: F401

pytestmark = pytest.mark.sandbox

FIXTURE = load_fixture(Path(__file__).resolve().parents[2] / "fixtures" / "idor-invoice")

_NOT_FOUND = '        raise HTTPException(status_code=404, detail="invoice not found")\n'
SEARCH = "    if invoice is None:\n" + _NOT_FOUND
REPLACE = '    if invoice is None or invoice["tenant"] != tenant:\n' + _NOT_FOUND


class RecordedLLM:
    """Replays the answers of a model: the plan of the fixture and one fix."""

    def __init__(self, replace: str) -> None:
        card = ImpactCard(
            risk_plain_english="A user could read the invoice of another company.",
            sandbox_proof_summary="The exploit request read the invoice of tenant B.",
            why_fix_is_safe="The lookup only changes who may read an invoice.",
        )
        edit = SearchReplaceEdit(file_path="app.py", search=SEARCH, replace=replace)
        self._proposal = PatchProposal(edits=[edit], impact_card=card)

    async def complete(self, *, system: str, user: str, response_model: Any) -> Any:
        output: Any = FIXTURE.spec.attack_plan if response_model is AttackPlan else self._proposal
        return LLMCompletion(
            output=output, model="recorded", latency_ms=0, input_tokens=None, output_tokens=None
        )


class ListLedger:
    def __init__(self) -> None:
        self.scans: list[ScanResponse] = []

    async def append(self, scan: ScanResponse) -> str:
        self.scans.append(scan)
        return f"digest-{len(self.scans)}"

    async def get(self, scan_id: str) -> ScanResponse | None:
        return None


async def _gate(
    image: str,  # noqa: F811
    replace: str,
    ledger: ListLedger,
) -> ScanResponse:
    return await run_gate(
        FIXTURE.bundle,
        llm=RecordedLLM(replace),
        runners=[DockerRunner(image=image)],
        ledger=ledger,
        settings=Settings(_env_file=None, max_patch_attempts=1),
        credentials=FIXTURE.spec.tenant_a_headers,
        smoke_requests=FIXTURE.spec.smoke_requests,
        owner_read=OwnerRead(
            request=HttpRequestSpec(
                method="GET", path="/invoices/2", headers=FIXTURE.spec.tenant_b_headers
            ),
            canary_type="tenant_b",
        ),
    )


async def test_the_pipeline_verifies_a_fix_of_idor_invoice(image: str) -> None:  # noqa: F811
    ledger = ListLedger()

    response = await _gate(image, REPLACE, ledger)

    assert response.verdict == "PATCHED_VERIFIED", response.review_reason
    assert response.execution_mode == "LIVE_DOCKER_SANDBOX"
    assert response.oracle_result is not None
    assert response.oracle_result.exploit_blocked
    assert response.oracle_result.promoted_smoke_count == 2
    assert [trace.status for trace in response.stages] == ["COMPLETED"] * 5
    assert len(ledger.scans) == 1
    exploits = [item for item in response.transcripts if item.phase == "exploit"]
    replays = [item for item in response.transcripts if item.phase == "verify"]
    assert exploits
    assert len(replays) == len(exploits)
    for attack, replay in zip(exploits, replays, strict=True):
        assert replay.request == attack.request
        assert replay.vuln_class == attack.vuln_class
        assert replay.status == 404
        assert CANARY_CAPTURED in attack.body
        assert CANARY_CAPTURED not in replay.body


async def test_the_pipeline_does_not_verify_a_patch_that_changes_nothing(
    image: str,  # noqa: F811
) -> None:
    ledger = ListLedger()

    response = await _gate(image, SEARCH.replace("not found", "missing"), ledger)

    assert response.verdict == "NEEDS_HUMAN_REVIEW"
    assert response.oracle_result is not None
    assert response.oracle_result.canary_leaked
    assert len(ledger.scans) == 1
    replays = [item for item in response.transcripts if item.phase == "verify"]
    assert replays
    assert all(item.vuln_class == "idor" for item in replays)
    assert all(CANARY_CAPTURED in item.body for item in replays)
