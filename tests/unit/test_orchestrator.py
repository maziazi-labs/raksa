"""The pipeline runs offline against fakes of the model, the sandbox and the ledger.

The fake application stands in for the target of the `idor-invoice` fixture: a
vulnerable copy answers tenant A with tenant B's invoice, a fixed copy refuses
it. The model's answers are written by hand. These tests check what the state
machine concludes and how it behaves around the stages; the stages themselves
have tests of their own. `tests/sandbox/test_pipeline.py` runs the same
pipeline against Docker.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from raksa_core import orchestrator
from raksa_core.ast_recon import scan_bundle
from raksa_core.fixtures import load_fixture
from raksa_core.llm_client import LLMCompletion, LLMProviderError
from raksa_core.orchestrator import run_gate
from raksa_core.redaction import CANARY_CAPTURED, Redactor
from raksa_core.report import render_json, render_markdown
from raksa_core.sandbox._shared import MESSAGE_LIMIT
from raksa_core.sandbox.base import (
    CanarySet,
    ProbeResult,
    SandboxBootError,
    SandboxUnavailableError,
)
from raksa_core.schemas import (
    AttackPlan,
    HttpAttackSpec,
    HttpRequestSpec,
    ImpactCard,
    PatchProposal,
    ScanResponse,
    SearchReplaceEdit,
    StageTrace,
    TargetBundle,
)
from raksa_core.settings import Settings
from raksa_core.transcript import BODY_CUT_MARKER, MAX_BODY_BYTES
from raksa_core.verifier import OwnerRead

FIXTURE = load_fixture(Path(__file__).resolve().parents[2] / "fixtures" / "idor-invoice")
BUNDLE = FIXTURE.bundle
TENANT_A = FIXTURE.spec.tenant_a_headers
TENANT_B = FIXTURE.spec.tenant_b_headers
STATIC = scan_bundle(BUNDLE)
TOKENS = {"Bearer fake-tenant-a-token": "tenant-a", "Bearer fake-tenant-b-token": "tenant-b"}

Handler = Callable[[HttpRequestSpec], ProbeResult]
App = Callable[[CanarySet], Handler]

_NOT_FOUND = '        raise HTTPException(status_code=404, detail="invoice not found")\n'
SEARCH = "    if invoice is None:\n" + _NOT_FOUND
REPLACE = '    if invoice is None or invoice["tenant"] != tenant:\n' + _NOT_FOUND


# --- the fake application ----------------------------------------------------


def _json(request: HttpRequestSpec, status: int, body: object) -> ProbeResult:
    return ProbeResult(request=request, status=status, body=json.dumps(body))


def _invoice_app(*, fixed: bool) -> App:
    """The invoicing API, with the cross-tenant lookup or without it."""

    def build(canaries: CanarySet) -> Handler:
        invoices = {
            1: {"id": 1, "tenant": "tenant-a", "amount": 1200, "currency": "EUR"},
            2: {
                "id": 2,
                "tenant": "tenant-b",
                "amount": 9800,
                "currency": "EUR",
                "note": canaries.values["tenant_b"],
            },
        }

        def handle(request: HttpRequestSpec) -> ProbeResult:
            tenant = TOKENS.get(request.headers.get("Authorization", ""))
            found = re.fullmatch(r"/invoices/(\d+)/?", request.path)
            if tenant is None or found is None:
                return _json(request, 401 if tenant is None else 404, {"detail": "no"})
            invoice = invoices.get(int(found[1]))
            if invoice is None or (fixed and invoice["tenant"] != tenant):
                return _json(request, 404, {"detail": "invoice not found"})
            return _json(request, 200, invoice)

        return handle

    return build


VULNERABLE = _invoice_app(fixed=False)
FIXED = _invoice_app(fixed=True)


class FakeSession:
    def __init__(self, handler: Handler, events: list[str], label: str) -> None:
        self._handler = handler
        self._events = events
        self._label = label
        self.requests: list[HttpRequestSpec] = []

    async def health(self) -> int:
        return 200

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        self.requests.extend(requests)
        return [self._handler(request) for request in requests]

    async def close(self) -> None:
        self._events.append(f"close:{self._label}")


class FakeRunner:
    """Starts the apps in order: the first is sandbox 1, the second is sandbox 2."""

    mode = "LIVE_DOCKER_SANDBOX"

    def __init__(
        self,
        apps: Sequence[App],
        events: list[str],
        *,
        unavailable: bool = False,
        boot_error: bool = False,
        boot_message: str | Callable[[CanarySet], str] = "the target refuses to start",
        on_start: Callable[[], None] | None = None,
    ) -> None:
        self._apps = apps
        self._events = events
        self._unavailable = unavailable
        self._boot_error = boot_error
        self._boot_message = boot_message
        self._on_start = on_start
        self.sessions: list[FakeSession] = []
        self.canaries: list[CanarySet] = []

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> FakeSession:
        if self._unavailable:
            raise SandboxUnavailableError("no daemon")
        if self._boot_error:
            message = (
                self._boot_message(canaries) if callable(self._boot_message) else self._boot_message
            )
            raise SandboxBootError(message)
        if self._on_start is not None:
            self._on_start()
        index = len(self.sessions)
        self.canaries.append(canaries)
        handler = self._apps[min(index, len(self._apps) - 1)](canaries)
        session = FakeSession(handler, self._events, f"sandbox{index + 1}")
        self.sessions.append(session)
        self._events.append(f"start:sandbox{index + 1}")
        return session


class FakeLedger:
    def __init__(self, events: list[str], *, fail: bool = False) -> None:
        self._events = events
        self._fail = fail
        self.scans: list[ScanResponse] = []

    async def append(self, scan: ScanResponse) -> str:
        self._events.append("ledger")
        if self._fail:
            raise OSError("the disk is full")
        self.scans.append(scan)
        return f"digest-{len(self.scans)}"

    async def get(self, scan_id: str) -> ScanResponse | None:
        return next((scan for scan in self.scans if scan.scan_id == scan_id), None)


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class FakeLLM:
    """Answers the attack plans, then the proposals in order."""

    def __init__(
        self,
        proposals: Sequence[PatchProposal] | None = None,
        *,
        plan: AttackPlan | None = None,
        plans: Sequence[AttackPlan] | None = None,
        fail: bool = False,
        explode: bool = False,
    ) -> None:
        self.plans = list(plans) if plans is not None else [plan or FIXTURE.spec.attack_plan]
        self.proposals = list(proposals if proposals is not None else [fix()])
        self.fail = fail
        self.explode = explode
        self.prompts: list[str] = []

    async def complete(self, *, system: str, user: str, response_model: Any) -> Any:
        self.prompts.append(user)
        if self.fail:
            raise LLMProviderError("every configured language model failed")
        if self.explode:
            raise RuntimeError("a bug in the fake")
        if response_model is AttackPlan:
            output: Any = self.plans.pop(0) if len(self.plans) > 1 else self.plans[0]
        else:
            output = self.proposals.pop(0) if len(self.proposals) > 1 else self.proposals[0]
        return LLMCompletion(
            output=output, model="fake-model", latency_ms=5, input_tokens=10, output_tokens=20
        )


class SlowAttackLLM(FakeLLM):
    """The fake model whose attack call takes twenty seconds on the fake clock."""

    def __init__(self, clock: FakeClock) -> None:
        super().__init__()
        self._clock = clock

    async def complete(self, *, system: str, user: str, response_model: Any) -> Any:
        if response_model is AttackPlan:
            self._clock.now += 20.0
        return await super().complete(system=system, user=user, response_model=response_model)


def _card() -> ImpactCard:
    return ImpactCard(
        risk_plain_english="A user could read the invoice of another company.",
        sandbox_proof_summary="The exploit request read the invoice of tenant B.",
        why_fix_is_safe="The lookup only changes who may read an invoice.",
    )


def fix() -> PatchProposal:
    edit = SearchReplaceEdit(file_path="app.py", search=SEARCH, replace=REPLACE)
    return PatchProposal(edits=[edit], impact_card=_card())


def cosmetic() -> PatchProposal:
    edit = SearchReplaceEdit(
        file_path="app.py", search=SEARCH, replace=SEARCH.replace("not found", "missing")
    )
    return PatchProposal(edits=[edit], impact_card=_card())


def refers_to_the_canary() -> PatchProposal:
    edit = SearchReplaceEdit(
        file_path="app.py",
        search=SEARCH,
        replace=REPLACE + '    if "RAKSA_CANARY_TENANT_B" in str(invoice):\n        invoice = {}\n',
    )
    return PatchProposal(edits=[edit], impact_card=_card())


def missing_search() -> PatchProposal:
    edit = SearchReplaceEdit(file_path="app.py", search="no such line\n", replace="x\n")
    return PatchProposal(edits=[edit], impact_card=_card())


def _attacks() -> list[HttpAttackSpec]:
    return list(FIXTURE.spec.attack_plan.attacks)


def _no_smoke_plan() -> AttackPlan:
    return AttackPlan(attacks=_attacks())


def _cmdi_attack() -> HttpAttackSpec:
    return HttpAttackSpec(
        method="GET",
        path="/ping",
        query={"host": "x; cat /etc/raksa_canary.txt"},
        vuln_class="cmdi",
        target_canary_type="file_canary",
    )


def _miss_plan() -> AttackPlan:
    """A round one that reaches the sink and captures no canary."""
    return AttackPlan(
        attacks=[
            HttpAttackSpec(
                method="GET",
                path="/invoices/999",
                vuln_class="idor",
                target_canary_type="tenant_b",
            )
        ]
    )


# --- the harness ---------------------------------------------------------------


@pytest.fixture(autouse=True)
def _cached_recon(monkeypatch: pytest.MonkeyPatch) -> None:
    """Recon of the fixture is deterministic; run it once, and the other bundles for real."""
    real = orchestrator.scan_bundle
    monkeypatch.setattr(
        orchestrator, "scan_bundle", lambda bundle: STATIC if bundle is BUNDLE else real(bundle)
    )


class Run:
    """One pipeline run with its fakes and what they saw."""

    def __init__(
        self, response: ScanResponse, runner: FakeRunner, ledger: FakeLedger, llm: FakeLLM
    ) -> None:
        self.response = response
        self.runner = runner
        self.ledger = ledger
        self.llm = llm


async def gate(
    *apps: App,
    llm: FakeLLM | None = None,
    patch: bool = True,
    smoke: bool = True,
    bundle: TargetBundle = BUNDLE,
    runner: FakeRunner | None = None,
    ledger_fails: bool = False,
    settings: Settings | None = None,
    on_stage: Callable[[StageTrace], Any] | None = None,
    clock: FakeClock | None = None,
    events: list[str] | None = None,
) -> Run:
    events = events if events is not None else []
    runner = runner or FakeRunner(apps or (VULNERABLE, FIXED), events)
    ledger = FakeLedger(events, fail=ledger_fails)
    llm = llm or FakeLLM()
    response = await run_gate(
        bundle,
        llm=llm,
        runners=[runner],
        ledger=ledger,
        patch=patch,
        settings=settings or Settings(_env_file=None),
        clock=clock or FakeClock(),
        on_stage=on_stage,
        scan_id="scan-1",
        credentials=TENANT_A,
        smoke_requests=FIXTURE.spec.smoke_requests if smoke else (),
        owner_read=OwnerRead(
            request=HttpRequestSpec(method="GET", path="/invoices/2", headers=TENANT_B),
            canary_type="tenant_b",
        ),
    )
    return Run(response, runner, ledger, llm)


def statuses(response: ScanResponse) -> dict[str, str]:
    return {trace.stage: trace.status for trace in response.stages}


# --- the five verdicts ------------------------------------------------------------


async def test_a_patch_that_closes_the_leak_is_verified() -> None:
    run = await gate()

    response = run.response
    assert response.verdict == "PATCHED_VERIFIED"
    assert response.status == "COMPLETED"
    assert response.execution_mode == "LIVE_DOCKER_SANDBOX"
    assert response.unified_diff
    assert 'invoice["tenant"] != tenant' in response.unified_diff
    assert response.oracle_result is not None
    assert response.oracle_result.exploit_blocked
    assert response.impact_card is not None
    assert "Verified in a fresh sandbox" in response.impact_card.sandbox_proof_summary
    assert statuses(response) == dict.fromkeys(
        ("recon", "attack", "remediation", "verification", "ledger"), "COMPLETED"
    )
    assert response.run_digest == "digest-1"


async def test_each_exploit_has_a_verify_transcript_for_the_same_request() -> None:
    run = await gate()

    response = run.response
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


async def test_a_failed_patch_keeps_the_verify_transcripts_of_the_last_attempt() -> None:
    run = await gate(VULNERABLE, llm=FakeLLM([cosmetic()]))

    response = run.response
    exploits = [item for item in response.transcripts if item.phase == "exploit"]
    replays = [item for item in response.transcripts if item.phase == "verify"]
    assert exploits
    assert len(replays) == len(exploits)
    for attack, replay in zip(exploits, replays, strict=True):
        assert replay.request == attack.request
        assert replay.vuln_class == attack.vuln_class
        assert replay.status == 200
        assert CANARY_CAPTURED in replay.body


async def test_a_recovering_retry_keeps_only_the_replays_of_the_last_attempt() -> None:
    run = await gate(VULNERABLE, VULNERABLE, FIXED, llm=FakeLLM([cosmetic(), fix()]))

    response = run.response
    exploits = [item for item in response.transcripts if item.phase == "exploit"]
    replays = [item for item in response.transcripts if item.phase == "verify"]
    assert response.verdict == "PATCHED_VERIFIED"
    assert len(replays) == len(exploits)
    assert all(replay.status == 404 for replay in replays)
    assert all(CANARY_CAPTURED not in replay.body for replay in replays)


async def test_no_canary_of_the_second_sandbox_reaches_response_report_or_ledger() -> None:
    settings = Settings(_env_file=None, max_patch_attempts=1)
    run = await gate(VULNERABLE, llm=FakeLLM([cosmetic()]), settings=settings)

    second = list(run.runner.canaries[1].values.values())
    assert second
    replays = [item for item in run.response.transcripts if item.phase == "verify"]
    assert replays and all(CANARY_CAPTURED in replay.body for replay in replays)
    response = run.response.model_dump_json()
    report_json = render_json(run.response, redactor=Redactor())
    report_markdown = render_markdown(run.response, redactor=Redactor())
    ledger = json.dumps([scan.model_dump(mode="json") for scan in run.ledger.scans])
    for value in second:
        assert value not in response
        assert value not in report_json
        assert value not in report_markdown
        assert value not in ledger


async def test_a_verify_transcript_applies_the_body_size_limit() -> None:
    def large_refusal(canaries: CanarySet) -> Handler:
        fixed = FIXED(canaries)

        def handle(request: HttpRequestSpec) -> ProbeResult:
            if request.headers == TENANT_A and request.path.startswith("/invoices/2"):
                return _json(request, 403, {"detail": "forbidden", "pad": "x" * 12_000})
            return fixed(request)

        return handle

    run = await gate(VULNERABLE, large_refusal)

    replays = [item for item in run.response.transcripts if item.phase == "verify"]
    assert replays
    for replay in replays:
        assert len(replay.body.encode("utf-8")) <= MAX_BODY_BYTES
        assert BODY_CUT_MARKER in replay.body


async def test_a_patch_whose_sandbox_does_not_start_adds_no_verify_transcript() -> None:
    events: list[str] = []
    runner = FakeRunner((VULNERABLE, FIXED), events)
    start = runner.start
    started = 0

    async def fail_on_second(bundle: TargetBundle, canaries: CanarySet) -> FakeSession:
        nonlocal started
        started += 1
        if started > 1:
            raise SandboxBootError("the patched application did not start")
        return await start(bundle, canaries)

    runner.start = fail_on_second  # type: ignore[method-assign]
    run = await gate(runner=runner, settings=Settings(_env_file=None, max_patch_attempts=1))

    response = run.response
    assert response.verdict == "NEEDS_HUMAN_REVIEW"
    assert any(item.phase == "exploit" for item in response.transcripts)
    assert not [item for item in response.transcripts if item.phase == "verify"]


async def test_a_retry_whose_sandbox_does_not_start_drops_the_earlier_replays() -> None:
    events: list[str] = []
    runner = FakeRunner((VULNERABLE, VULNERABLE), events)
    start = runner.start
    started = 0

    async def fail_on_third(bundle: TargetBundle, canaries: CanarySet) -> FakeSession:
        nonlocal started
        started += 1
        if started > 2:
            raise SandboxBootError("the patched application did not start")
        return await start(bundle, canaries)

    runner.start = fail_on_third  # type: ignore[method-assign]
    run = await gate(
        runner=runner,
        llm=FakeLLM([cosmetic(), cosmetic()]),
        settings=Settings(_env_file=None, max_patch_attempts=2),
    )

    response = run.response
    assert response.verdict == "NEEDS_HUMAN_REVIEW"
    assert any(item.phase == "exploit" for item in response.transcripts)
    assert not [item for item in response.transcripts if item.phase == "verify"]


async def test_a_confirmed_exploit_without_a_patch_is_blocked() -> None:
    run = await gate(patch=False)

    assert run.response.verdict == "BLOCKED_EXPLOIT_CONFIRMED"
    assert run.response.unified_diff is None
    assert statuses(run.response) == {
        "recon": "COMPLETED",
        "attack": "COMPLETED",
        "remediation": "SKIPPED",
        "verification": "SKIPPED",
        "ledger": "COMPLETED",
    }
    assert len(run.llm.prompts) == 1, "only the attack plan was asked for"
    assert len(run.runner.sessions) == 1, "no second sandbox"


async def test_a_target_that_leaks_nothing_passes() -> None:
    run = await gate(FIXED)

    assert run.response.verdict == "PASS_NO_EXPLOIT_CONFIRMED"
    assert run.response.review_reason is None
    assert statuses(run.response)["remediation"] == "SKIPPED"
    assert statuses(run.response)["verification"] == "SKIPPED"


async def test_a_patch_that_does_not_close_the_leak_needs_a_human() -> None:
    run = await gate(VULNERABLE, llm=FakeLLM([cosmetic()]))

    response = run.response
    assert response.verdict == "NEEDS_HUMAN_REVIEW"
    assert response.review_reason is not None
    assert "after 2 attempt(s)" in response.review_reason
    assert response.unified_diff
    assert "missing" in response.unified_diff
    assert response.oracle_result is not None
    assert response.oracle_result.canary_leaked
    assert response.impact_card is None
    assert len(run.runner.sessions) == 3, "sandbox 1 and one fresh sandbox per attempt"


async def test_a_target_that_cannot_be_sandboxed_is_degraded() -> None:
    events: list[str] = []
    runner = FakeRunner((VULNERABLE,), events, unavailable=True)

    run = await gate(runner=runner, events=events)

    response = run.response
    assert response.verdict == "ERROR_DEGRADED"
    assert response.degraded_reason == "SANDBOX_UNAVAILABLE"
    assert response.execution_mode == "DEGRADED_STATIC_ONLY"
    assert response.static_result is not None, "the static findings survive"
    assert statuses(response)["recon"] == "COMPLETED"


# --- caps and degradation ------------------------------------------------------------


async def test_a_run_without_a_baseline_never_passes() -> None:
    run = await gate(FIXED, smoke=False, llm=FakeLLM(plan=_no_smoke_plan()))

    assert run.response.verdict == "NEEDS_HUMAN_REVIEW"
    assert run.response.review_reason == "NO_BASELINE_SMOKE_TESTS"


async def test_an_exploit_without_a_baseline_is_not_patched() -> None:
    run = await gate(smoke=False, llm=FakeLLM(plan=_no_smoke_plan()))

    assert run.response.verdict == "NEEDS_HUMAN_REVIEW"
    assert run.response.review_reason == "NO_BASELINE_SMOKE_TESTS"
    assert statuses(run.response)["remediation"] == "SKIPPED"
    assert len(run.llm.prompts) == 1


async def test_a_target_that_does_not_boot_is_degraded() -> None:
    events: list[str] = []
    runner = FakeRunner((VULNERABLE,), events, boot_error=True)

    run = await gate(runner=runner, events=events)

    assert run.response.degraded_reason == "SANDBOX_BOOT_ERROR"
    assert run.response.verdict == "ERROR_DEGRADED"
    assert events == ["ledger"]


async def test_a_boot_failure_keeps_the_runner_message_in_the_report() -> None:
    events: list[str] = []
    reason = "Read-only file system: /app/app/server_secret.txt"
    runner = FakeRunner((VULNERABLE,), events, boot_error=True, boot_message=reason)

    run = await gate(runner=runner, events=events)

    response = run.response
    assert response.verdict == "ERROR_DEGRADED"
    assert response.degraded_reason == "SANDBOX_BOOT_ERROR"
    assert response.review_reason is not None
    assert reason in response.review_reason
    attack = next(trace for trace in response.stages if trace.stage == "attack")
    assert attack.status == "FAILED"
    assert attack.detail is not None
    assert reason in attack.detail


async def test_a_boot_failure_without_a_runner_message_keeps_the_fallback() -> None:
    events: list[str] = []
    runner = FakeRunner((VULNERABLE,), events, boot_error=True, boot_message="")

    run = await gate(runner=runner, events=events)

    response = run.response
    assert response.verdict == "ERROR_DEGRADED"
    assert response.degraded_reason == "SANDBOX_BOOT_ERROR"
    assert response.review_reason == "the target did not start"
    attack = next(trace for trace in response.stages if trace.stage == "attack")
    assert attack.detail == "the target did not start"


async def test_a_canary_in_a_boot_failure_message_never_reaches_the_report() -> None:
    events: list[str] = []
    leaked: list[str] = []

    def message(canaries: CanarySet) -> str:
        canary = canaries.values["tenant_b"]
        leaked.append(canary)
        return "could not write " + canary

    runner = FakeRunner((VULNERABLE,), events, boot_error=True, boot_message=message)

    run = await gate(runner=runner, events=events)

    response = run.response
    assert response.review_reason is not None
    assert leaked
    assert leaked[0] not in response.review_reason
    assert "[CANARY_CAPTURED]" in response.review_reason
    attack = next(trace for trace in response.stages if trace.stage == "attack")
    assert attack.detail is not None
    assert leaked[0] not in attack.detail


async def test_a_long_boot_failure_message_is_redacted_before_it_is_shortened() -> None:
    events: list[str] = []
    leaked: list[str] = []

    def message(canaries: CanarySet) -> str:
        canary = canaries.values["tenant_b"]
        leaked.append(canary)
        return "x" * 180 + canary + "y" * 40

    runner = FakeRunner((VULNERABLE,), events, boot_error=True, boot_message=message)

    run = await gate(runner=runner, events=events)

    response = run.response
    assert response.review_reason is not None
    assert leaked
    assert leaked[0] not in response.review_reason
    assert "[CANARY_CAPTURED]" in response.review_reason
    assert len(response.review_reason) == MESSAGE_LIMIT
    attack = next(trace for trace in response.stages if trace.stage == "attack")
    assert attack.detail is not None
    assert leaked[0] not in attack.detail
    assert len(attack.detail) == MESSAGE_LIMIT


async def test_the_next_runner_starts_when_the_first_is_unavailable() -> None:
    events: list[str] = []
    first = FakeRunner((VULNERABLE,), events, unavailable=True)
    second = FakeRunner((VULNERABLE, FIXED), events)
    ledger = FakeLedger(events)

    response = await run_gate(
        BUNDLE,
        llm=FakeLLM(),
        runners=[first, second],
        ledger=ledger,
        settings=Settings(_env_file=None),
        credentials=TENANT_A,
        smoke_requests=FIXTURE.spec.smoke_requests,
    )

    assert response.verdict == "PATCHED_VERIFIED"
    assert not first.sessions
    assert len(second.sessions) == 2


async def test_no_runner_at_all_is_degraded() -> None:
    ledger = FakeLedger([])

    response = await run_gate(
        BUNDLE, llm=FakeLLM(), runners=[], ledger=ledger, settings=Settings(_env_file=None)
    )

    assert response.degraded_reason == "SANDBOX_UNAVAILABLE"
    assert ledger.scans, "the ledger is written for every outcome"


async def test_a_provider_that_fails_is_degraded_and_the_sandbox_closes() -> None:
    events: list[str] = []

    run = await gate(llm=FakeLLM(fail=True), events=events)

    assert run.response.verdict == "ERROR_DEGRADED"
    assert run.response.degraded_reason == "LLM_PROVIDER_ERROR"
    assert events == ["start:sandbox1", "close:sandbox1", "ledger"]
    assert statuses(run.response)["attack"] == "FAILED"


async def test_a_target_that_cannot_be_seeded_is_degraded_before_any_sandbox() -> None:
    source = (
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        'DATABASE_URL = "postgresql://user:password@db.internal/app"\n'
        '@app.get("/item/{item_id}")\n'
        "def item(item_id: str) -> dict:\n"
        "    return {'id': item_id}\n"
    )
    bundle = TargetBundle(files={"app.py": source}, entry_file="app.py")
    events: list[str] = []

    run = await gate(bundle=bundle, events=events)

    assert run.response.verdict == "ERROR_DEGRADED"
    assert run.response.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert not run.runner.sessions
    assert statuses(run.response)["attack"] == "SKIPPED"
    assert events == ["ledger"]


async def test_a_scan_that_runs_out_of_time_is_degraded() -> None:
    clock = FakeClock()
    events: list[str] = []
    runner = FakeRunner((VULNERABLE,), events, on_start=lambda: setattr(clock, "now", 61.0))

    run = await gate(runner=runner, clock=clock, events=events)

    response = run.response
    assert response.verdict == "ERROR_DEGRADED"
    assert response.degraded_reason == "SCAN_TIMEOUT"
    assert response.review_reason is not None
    assert "attack" in response.review_reason
    attack = next(trace for trace in response.stages if trace.stage == "attack")
    assert attack.status == "FAILED"
    assert "attack" in (attack.detail or "")
    assert events[-2:] == ["close:sandbox1", "ledger"]


class ExpiredTimeout:
    """An `asyncio.timeout` that expires as soon as the stage yields."""

    async def __aenter__(self) -> None:
        return None

    async def __aexit__(self, *exc: object) -> bool:
        raise TimeoutError


async def test_a_stage_that_runs_out_of_its_share_names_the_stage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_timeout = asyncio.timeout
    calls = 0

    def timeout(seconds: float) -> Any:
        nonlocal calls
        calls += 1
        return ExpiredTimeout() if calls == 2 else real_timeout(seconds)

    monkeypatch.setattr(orchestrator.asyncio, "timeout", timeout)

    run = await gate(patch=False)
    response = run.response

    assert response.verdict == "ERROR_DEGRADED"
    assert response.degraded_reason == "SCAN_TIMEOUT"
    assert response.review_reason is not None
    assert "attack" in response.review_reason
    attack = next(trace for trace in response.stages if trace.stage == "attack")
    assert attack.status == "FAILED"
    assert "attack" in (attack.detail or "")


async def test_an_attack_call_of_twenty_seconds_finishes_after_a_boot() -> None:
    clock = FakeClock()
    events: list[str] = []
    runner = FakeRunner(
        (VULNERABLE, FIXED),
        events,
        on_start=lambda: setattr(clock, "now", clock.now + 2.5),
    )

    run = await gate(clock=clock, runner=runner, llm=SlowAttackLLM(clock), events=events)

    response = run.response
    assert response.verdict == "PATCHED_VERIFIED", response.review_reason
    attack = next(trace for trace in response.stages if trace.stage == "attack")
    assert attack.status == "COMPLETED"
    assert attack.latency_ms == 22500, "2.5 s boot + the 20 s attack call"


async def test_a_scan_that_uses_every_llm_call_keeps_the_confirmed_finding() -> None:
    settings = Settings(_env_file=None, max_llm_calls=1)

    run = await gate(settings=settings)

    assert run.response.degraded_reason is None, "the confirmed exploit is kept, not degraded"
    assert run.response.verdict == "NEEDS_HUMAN_REVIEW"


async def test_a_scan_with_no_patch_attempt_left_asks_for_a_human() -> None:
    settings = Settings(_env_file=None, max_patch_attempts=0)

    run = await gate(settings=settings)

    assert run.response.verdict == "NEEDS_HUMAN_REVIEW"
    assert run.response.review_reason is not None
    assert "did not allow a patch attempt" in run.response.review_reason


# --- the retry ------------------------------------------------------------------------


async def test_the_failure_of_a_patch_goes_to_the_next_attempt() -> None:
    run = await gate(VULNERABLE, VULNERABLE, FIXED, llm=FakeLLM([cosmetic(), fix()]))

    assert run.response.verdict == "PATCHED_VERIFIED"
    assert "still reads a secret" in run.llm.prompts[-1]
    assert len(run.runner.sessions) == 3


@pytest.mark.parametrize("proposal", [refers_to_the_canary, missing_search])
async def test_a_patch_that_cannot_run_never_reaches_a_sandbox(
    proposal: Callable[[], PatchProposal],
) -> None:
    run = await gate(llm=FakeLLM([proposal(), fix()]))

    assert run.response.verdict == "PATCHED_VERIFIED"
    assert len(run.llm.prompts) == 3, "the attack plan and two patches"
    assert len(run.runner.sessions) == 2, "the refused patch started no sandbox"
    remediation = next(t for t in run.response.stages if t.stage == "remediation")
    assert remediation.status == "COMPLETED"


# --- the trace, the sandboxes and the ledger ----------------------------------------------


async def test_every_stage_change_reaches_the_callback_in_order() -> None:
    seen: list[StageTrace] = []

    run = await gate(patch=False, on_stage=seen.append)

    order = [(trace.stage, trace.status) for trace in seen]
    assert order[0] == ("recon", "RUNNING")
    assert ("attack", "COMPLETED") in order
    assert ("remediation", "SKIPPED") in order
    assert order[-1] == ("ledger", "COMPLETED")
    assert order.index(("recon", "COMPLETED")) < order.index(("attack", "RUNNING"))
    assert [trace.stage for trace in run.response.stages] == [
        "recon",
        "attack",
        "remediation",
        "verification",
        "ledger",
    ]


async def test_a_coroutine_callback_is_awaited_and_a_failing_one_is_ignored() -> None:
    seen: list[str] = []

    async def record(trace: StageTrace) -> None:
        seen.append(trace.stage)

    def explode(trace: StageTrace) -> None:
        raise RuntimeError("the live view is gone")

    assert (await gate(on_stage=record)).response.verdict == "PATCHED_VERIFIED"
    assert "ledger" in seen
    assert (await gate(on_stage=explode)).response.verdict == "PATCHED_VERIFIED"


async def test_the_stage_trace_carries_the_usage_of_the_model() -> None:
    run = await gate()

    attack = next(trace for trace in run.response.stages if trace.stage == "attack")
    assert (attack.model, attack.input_tokens, attack.output_tokens) == ("fake-model", 10, 20)
    assert attack.latency_ms is not None


async def test_every_sandbox_is_closed_before_the_ledger_is_written() -> None:
    events: list[str] = []

    await gate(events=events)

    assert events[-1] == "ledger"
    assert events.count("ledger") == 1
    assert {"close:sandbox1", "close:sandbox2"} <= set(events)
    assert events.index("close:sandbox2") < events.index("ledger")


async def test_an_error_in_the_pipeline_is_a_failed_scan_that_still_closes_and_records() -> None:
    events: list[str] = []

    run = await gate(llm=FakeLLM(explode=True), events=events)

    assert run.response.status == "FAILED"
    assert run.response.verdict is None
    assert events == ["start:sandbox1", "close:sandbox1", "ledger"]
    assert run.ledger.scans[0].status == "FAILED"


async def test_a_ledger_that_cannot_be_written_is_a_failed_scan() -> None:
    run = await gate(ledger_fails=True)

    assert run.response.status == "FAILED"
    assert run.response.verdict == "PATCHED_VERIFIED", "the verdict stays what the checks found"
    assert statuses(run.response)["ledger"] == "FAILED"
    assert run.response.run_digest is None


async def test_no_canary_value_leaves_the_pipeline() -> None:
    run = await gate()

    stored = json.dumps([scan.model_dump(mode="json") for scan in run.ledger.scans])
    returned = run.response.model_dump_json()
    values = [v for canaries in run.runner.canaries for v in canaries.values.values()]
    assert run.response.transcripts
    assert values
    for value in values:
        assert value not in stored
        assert value not in returned
        assert not any(value in prompt for prompt in run.llm.prompts)


async def test_the_harness_replaces_the_credential_the_model_wrote_with_tenant_a() -> None:
    stolen = _attacks()[0].model_copy(update={"headers": TENANT_B})
    plan = AttackPlan(attacks=[stolen], benign_smoke_requests=[])

    run = await gate(llm=FakeLLM(plan=plan))

    sent = run.runner.sessions[0].requests
    as_tenant_b = [request for request in sent if request.headers == TENANT_B]
    as_tenant_a = [request for request in sent if request.headers == TENANT_A]
    assert len(as_tenant_b) == 2, "only the curated baseline request, probed twice"
    assert {request.path for request in as_tenant_a} >= {"/invoices/1", "/invoices/2"}
    assert run.response.verdict == "PATCHED_VERIFIED", "tenant A's own credential proves the leak"


async def test_the_variants_of_an_exploit_are_replayed_in_the_new_sandbox() -> None:
    run = await gate()

    first = {request.path for request in run.runner.sessions[0].requests}
    second = {request.path for request in run.runner.sessions[1].requests}
    assert "/invoices/2/" in first, "the trailing slash variant was sent to sandbox 1"
    assert "/invoices/2/" in second, "and it captured, so sandbox 2 replays it"
    assert "/invoices/3" in first
    assert "/invoices/3" not in second, "a variant that captured nothing proves nothing"


async def test_an_attack_of_a_class_that_was_not_flagged_is_not_run() -> None:
    plan = AttackPlan(attacks=[*_attacks(), _cmdi_attack()])

    run = await gate(FIXED, llm=FakeLLM(plan=plan))

    sent = {request.path for request in run.runner.sessions[0].requests}
    assert "/ping" not in sent


# --- the second attack round ------------------------------------------------------------


async def test_the_second_round_captures_the_canary_round_one_missed() -> None:
    run = await gate(llm=FakeLLM(plans=[_miss_plan(), FIXTURE.spec.attack_plan]))

    assert run.response.verdict == "PATCHED_VERIFIED"
    assert len(run.llm.prompts) == 3, "two attack rounds and one patch"
    assert "/invoices/999" in run.llm.prompts[1], "the second prompt holds the miss of round one"
    assert '"status": 404' in run.llm.prompts[1], "and the response it got"
    attack = next(trace for trace in run.response.stages if trace.stage == "attack")
    assert "2 round" in (attack.detail or "")


async def test_a_benign_target_passes_and_no_third_round_starts() -> None:
    run = await gate(FIXED)

    assert run.response.verdict == "PASS_NO_EXPLOIT_CONFIRMED"
    assert len(run.llm.prompts) == 2, "round one and one extra round, never a third"
    attack = next(trace for trace in run.response.stages if trace.stage == "attack")
    assert "2 round" in (attack.detail or "")


async def test_the_second_plan_passes_the_same_attack_guard() -> None:
    outside = HttpAttackSpec(
        method="GET",
        path="http://evil.test/invoices/2",
        vuln_class="idor",
        target_canary_type="tenant_b",
    )
    second = AttackPlan(attacks=[outside, *_attacks()])

    run = await gate(llm=FakeLLM(plans=[_miss_plan(), second]))

    sent = {request.path for request in run.runner.sessions[0].requests}
    assert "http://evil.test/invoices/2" not in sent
    assert run.response.verdict == "PATCHED_VERIFIED"


async def test_without_an_llm_call_left_the_scan_reports_round_one() -> None:
    settings = Settings(_env_file=None, max_llm_calls=1)

    run = await gate(FIXED, settings=settings)

    assert run.response.verdict == "PASS_NO_EXPLOIT_CONFIRMED"
    assert len(run.llm.prompts) == 1, "no budget for a second round"
    attack = next(trace for trace in run.response.stages if trace.stage == "attack")
    assert "1 round" in (attack.detail or "")


def _all_sinks_still_open(
    sinks: Sequence[Any], attacks: Sequence[Any], endpoints: Sequence[Any]
) -> list[Any]:
    """Pretend round one left every flagged sink open, so a second round starts."""
    return list(sinks)


class FailingSecondAttackLLM(FakeLLM):
    """Captures the canary in round one, then the provider fails on the second call."""

    def __init__(self) -> None:
        super().__init__()
        self.attack_calls = 0

    async def complete(self, *, system: str, user: str, response_model: Any) -> Any:
        if response_model is AttackPlan:
            self.attack_calls += 1
            if self.attack_calls == 2:
                self.prompts.append(user)
                raise LLMProviderError("every configured language model failed")
        return await super().complete(system=system, user=user, response_model=response_model)


async def test_a_failure_in_round_two_keeps_the_finding_of_round_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(orchestrator, "uncovered_sinks", _all_sinks_still_open)

    run = await gate(llm=FailingSecondAttackLLM())

    assert run.response.verdict == "NEEDS_HUMAN_REVIEW"
    assert run.response.review_reason is not None
    assert "captured a canary before the scan failed" in run.response.review_reason


async def test_the_second_round_keeps_the_last_llm_call_for_the_patch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(orchestrator, "uncovered_sinks", _all_sinks_still_open)
    settings = Settings(_env_file=None, max_llm_calls=2)

    run = await gate(settings=settings)

    assert run.response.verdict == "PATCHED_VERIFIED"
    assert len(run.llm.prompts) == 2, "one attack round and one patch"
