"""The five-stage pipeline: recon, attack, remediation, verification, ledger.

`run_gate` connects the stages into one state machine that the CLI, the API and
the tests share. It decides nothing itself: every verdict comes from the
deterministic modules the stages call, and the language model only proposes
attacks and patches.

The transitions:

* **recon** reads the source and decides which flagged classes can be seeded. A
  target that cannot be seeded ends the run as `ERROR_DEGRADED`.
* **attack** starts sandbox 1, promotes the benign baseline, sends the attacks
  and their variants, and keeps what captured a canary. A flagged sink with no
  captured canary gets one more round, with the responses of the first, as long
  as the budget allows. Nothing captured is a pass, capped by the baseline. A
  capture with `patch=False` is `BLOCKED_EXPLOIT_CONFIRMED`.
* **remediation** and **verification** run once per patch attempt, as long as
  the budget allows another one. A patch that passes gate 2 is
  `PATCHED_VERIFIED`. When no attempt passes, a human has to look
  (`NEEDS_HUMAN_REVIEW`).
* **ledger** runs last, for every outcome, after every sandbox is closed.

A stage that does not run is `SKIPPED` and stays in the trace. A check that
did not run is never a pass: an unavailable sandbox, a provider that keeps
failing and a scan that runs out of time are `ERROR_DEGRADED`. A failure after
a confirmed exploit keeps that finding as `NEEDS_HUMAN_REVIEW`. Any other
unknown failure is `FAILED` with a logged id and no verdict.

Every dependency is a parameter, so a test runs the whole pipeline with fakes.

Known limit: the second canary at a path no prompt mentions
(`raksa_core.variants.random_canary_path`) is not used here. The sandbox runners
plant the four canaries of `CanarySet` and nothing else, so a file at a random
path cannot be planted yet.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import re
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from raksa_core.agents.attacker import generate_attack_plan, uncovered_sinks
from raksa_core.agents.remediator import RemediatorError, propose_patch
from raksa_core.ast_recon import scan_bundle
from raksa_core.attack_guard import DroppedRequest, validate_attack_plan
from raksa_core.baseline import (
    NO_BASELINE_SMOKE_TESTS,
    BaselineResult,
    cap_verdict,
    promote_smoke_requests,
)
from raksa_core.budget import Clock, ScanBudget, ScanTimeoutError
from raksa_core.errors import DegradedError, degraded_reason, review_reason
from raksa_core.ledger import LedgerStore
from raksa_core.llm_client import LLMProviderError, StructuredLLM
from raksa_core.logging import get_logger, scan_context
from raksa_core.oracles import captured_canaries
from raksa_core.patch_lint import lint_patch
from raksa_core.patching import PatchError, PatchResult, apply_edits
from raksa_core.redaction import Redactor
from raksa_core.sandbox._shared import first_line_of
from raksa_core.sandbox.base import (
    CanarySet,
    ProbeResult,
    SandboxBootError,
    SandboxRunner,
    SandboxSession,
    SandboxUnavailableError,
)
from raksa_core.sandbox.canary import CANARY_FILE_PATH, generate_canaries
from raksa_core.schemas import (
    DegradedReason,
    DualOracleResult,
    ExecutionMode,
    HttpAttackSpec,
    HttpRequestSpec,
    HttpTranscript,
    ImpactCard,
    ScanResponse,
    ScanStatus,
    SinkInfo,
    StageName,
    StageStatus,
    StageTrace,
    StaticScanResult,
    TargetBundle,
    Verdict,
    VulnClass,
)
from raksa_core.seeding import plan_seeding
from raksa_core.settings import Settings, get_settings
from raksa_core.transcript import build_transcript
from raksa_core.variants import build_variants
from raksa_core.verifier import HEALTH_OK, OwnerRead, patch_is_verified, verify_patch

__all__ = ["StageCallback", "run_gate"]

LOGGER = get_logger("core.orchestrator")

StageCallback = Callable[[StageTrace], Awaitable[None] | None]
"""Receives every `StageTrace` as it changes. It may be a plain function or a coroutine."""

STAGES: Final[tuple[StageName, ...]] = (
    "recon",
    "attack",
    "remediation",
    "verification",
    "ledger",
)
"""The stages, in the order of the trace."""

MAX_EXPLOIT_TRANSCRIPTS: Final = 8
"""The most captured exploits that keep a transcript."""

MAX_BASELINE_TRANSCRIPTS: Final = 4
"""The most promoted benign requests that keep a transcript."""

MAX_PATCH_ATTEMPTS: Final = 2
"""The most patch attempts one scan may make, whatever the settings allow."""

ALL_CLASSES: Final[frozenset[VulnClass]] = frozenset({"idor", "sqli", "cmdi", "path_traversal"})
"""Every class the pipeline attacks when recon flagged no sink at all."""


@dataclass(slots=True)
class _Outcome:
    """What the scan concluded, before the envelope is built."""

    verdict: Verdict | None
    status: ScanStatus = "COMPLETED"
    degraded_reason: DegradedReason | None = None
    review_reason: str | None = None
    unified_diff: str | None = None
    impact_card: ImpactCard | None = None
    oracle_result: DualOracleResult | None = None


@dataclass(slots=True)
class _State:
    """Everything the stages leave behind for the report."""

    static_result: StaticScanResult = field(default_factory=StaticScanResult)
    transcripts: list[HttpTranscript] = field(default_factory=list)
    verify_transcripts: list[HttpTranscript] = field(default_factory=list)
    unresolved_sinks: list[SinkInfo] = field(default_factory=list)
    execution_mode: ExecutionMode | None = None


@dataclass(frozen=True, slots=True)
class _Confirmed:
    """The requests that captured a canary in sandbox 1, and the sinks they prove."""

    proofs: list[tuple[HttpAttackSpec, ProbeResult]]
    sinks: list[SinkInfo]

    @property
    def exploits(self) -> list[HttpAttackSpec]:
        return [spec for spec, _ in self.proofs]


async def run_gate(
    bundle: TargetBundle,
    *,
    llm: StructuredLLM,
    runners: Sequence[SandboxRunner],
    ledger: LedgerStore,
    patch: bool = True,
    settings: Settings | None = None,
    clock: Clock = time.monotonic,
    on_stage: StageCallback | None = None,
    scan_id: str | None = None,
    credentials: Mapping[str, str] | None = None,
    resource_ids: Sequence[str] = (),
    smoke_requests: Sequence[HttpRequestSpec] = (),
    owner_read: OwnerRead | None = None,
) -> ScanResponse:
    """Run the pre-merge gate on a bundle.

    `patch=False` stops after a confirmed exploit (`BLOCKED_EXPLOIT_CONFIRMED`).

    `llm`, `runners`, `ledger` and `clock` are injected, so a test needs no
    network and no wall clock. `runners` are the candidates in order, as
    `select_runner` ranks them: the scan goes to the next one only when a runner
    raises `SandboxUnavailableError` before its target starts, and it never
    switches runners in the middle of a scan. No runner left is
    `ERROR_DEGRADED` with `SANDBOX_UNAVAILABLE`.

    `on_stage` receives each `StageTrace` as it changes, for the live view. A
    callback that raises never stops the scan.

    `credentials` are tenant A's headers: the harness sets them on IDOR attacks
    and on the benign requests the model wrote, because the guard removes the
    credentials a model put there. `smoke_requests` are the curated benign
    requests of a fixture or of `raksa.yaml`, which win over the model's.
    `owner_read` is the read with which the legitimate owner sees their own
    secret, for the positive control of gate 2.

    The ledger is written last, for every outcome. Every sandbox is closed
    before it. A pipeline error that is no budget limit and no verdict ends as
    a `FAILED` scan with no verdict.
    """
    scan = _Scan(
        bundle,
        llm=llm,
        runners=runners,
        ledger=ledger,
        patch=patch,
        settings=settings or get_settings(),
        clock=clock,
        on_stage=on_stage,
        scan_id=scan_id or uuid.uuid4().hex,
        credentials=dict(credentials or {}),
        resource_ids=resource_ids,
        smoke_requests=smoke_requests,
        owner_read=owner_read,
    )
    return await scan.run()


class _Scan:
    """The state machine of one scan."""

    def __init__(
        self,
        bundle: TargetBundle,
        *,
        llm: StructuredLLM,
        runners: Sequence[SandboxRunner],
        ledger: LedgerStore,
        patch: bool,
        settings: Settings,
        clock: Clock,
        on_stage: StageCallback | None,
        scan_id: str,
        credentials: dict[str, str],
        resource_ids: Sequence[str],
        smoke_requests: Sequence[HttpRequestSpec],
        owner_read: OwnerRead | None,
    ) -> None:
        self._bundle = bundle
        self._llm = llm
        self._runners = runners
        self._ledger = ledger
        self._patch = patch
        self._clock = clock
        self._on_stage = on_stage
        self._scan_id = scan_id
        self._credentials = credentials
        self._resource_ids = resource_ids
        self._smoke_requests = smoke_requests
        self._owner_read = owner_read
        # ponytail: two attempts is the contract of issue #58; raise the cap here
        # when a later issue wants more retries from the settings.
        capped = settings.model_copy(
            update={"max_patch_attempts": min(MAX_PATCH_ATTEMPTS, settings.max_patch_attempts)}
        )
        self._budget = ScanBudget.from_settings(capped, clock=clock)
        self._redactor = Redactor()
        self._state = _State()
        self._traces: dict[StageName, StageTrace] = {
            stage: StageTrace(stage=stage, status="PENDING") for stage in STAGES
        }
        self._started: dict[StageName, float] = {}
        self._sessions: list[SandboxSession] = []
        self._runner: SandboxRunner | None = None
        self._testable: set[VulnClass] = set()
        self._confirmed: _Confirmed | None = None
        self._baseline: BaselineResult | None = None

    # --- the run ------------------------------------------------------------

    async def run(self) -> ScanResponse:
        """Run every stage, close every sandbox and write the ledger."""
        with scan_context(self._scan_id, "pipeline", redactor=self._redactor):
            try:
                try:
                    outcome = await self._execute()
                except Exception as error:
                    outcome = await self._handle_error(error)
            finally:
                await self._close_sessions()
            return await self._write_ledger(outcome)

    async def _execute(self) -> _Outcome:
        canaries = generate_canaries(self._redactor)
        static = await self._recon()
        seeding_unresolved = await self._seeding(static, canaries)
        session = await self._start_sandbox(canaries)
        confirmed, baseline = await self._attack(session, static, seeding_unresolved, canaries)
        if not confirmed.proofs:
            return await self._no_exploit(baseline)
        if not self._patch:
            await self._skip_patch_stages("patch=False")
            return _Outcome("BLOCKED_EXPLOIT_CONFIRMED")
        if not baseline.promoted:
            await self._skip_patch_stages(NO_BASELINE_SMOKE_TESTS)
            return _Outcome("NEEDS_HUMAN_REVIEW", review_reason=NO_BASELINE_SMOKE_TESTS)
        if not confirmed.sinks:
            await self._skip_patch_stages("no static sink to patch")
            return _Outcome(
                "BLOCKED_EXPLOIT_CONFIRMED",
                review_reason="the exploit matches no sink that recon found, so no patch was tried",
            )
        return await self._patch_loop(session, static, confirmed, baseline, canaries)

    # --- recon --------------------------------------------------------------

    async def _recon(self) -> StaticScanResult:
        self._budget.check_time()
        await self._begin("recon")
        async with self._stage_time("recon"):
            static = await asyncio.to_thread(scan_bundle, self._bundle)
        self._state.static_result = static
        await self._end(
            "recon",
            "COMPLETED",
            f"{len(static.endpoints)} routes, {len(static.dangerous_sinks)} sinks",
        )
        return static

    async def _seeding(self, static: StaticScanResult, canaries: CanarySet) -> list[SinkInfo]:
        """Decide what can be seeded. A target that cannot be seeded ends the run."""
        decision = plan_seeding(self._bundle, static, canaries)
        self._state.unresolved_sinks = list(decision.unresolved_sinks)
        if decision.degraded:
            for stage in ("attack", "remediation", "verification"):
                await self._skip(stage, "the target cannot be seeded")
            raise DegradedError(
                "UNSEEDABLE_DYNAMIC_CHECK", decision.reason or "the target cannot be seeded"
            )
        self._testable = set(decision.testable_classes)
        return list(decision.unresolved_sinks)

    # --- sandbox 1 ----------------------------------------------------------

    async def _start_sandbox(self, canaries: CanarySet) -> SandboxSession:
        """Start sandbox 1 on the first runner that can."""
        self._budget.check_time()
        await self._begin("attack")
        for runner in self._runners:
            try:
                session = await runner.start(self._bundle, canaries)
            except SandboxUnavailableError:
                continue
            except SandboxBootError as error:
                # The runner redacts before it shortens its message; do it again
                # because this detail reaches the stage trace as well as the report.
                detail = (
                    first_line_of(self._redactor.redact(str(error))) or "the target did not start"
                )
                await self._stop_before_patch(detail)
                raise DegradedError("SANDBOX_BOOT_ERROR", detail) from None
            self._sessions.append(session)
            self._runner = runner
            self._state.execution_mode = runner.mode
            return session
        await self._stop_before_patch("no sandbox is available")
        raise DegradedError("SANDBOX_UNAVAILABLE", "no sandbox runner is available on this machine")

    async def _stop_before_patch(self, detail: str) -> None:
        await self._end("attack", "FAILED", detail)
        await self._skip_patch_stages(detail)

    # --- attack -------------------------------------------------------------

    async def _attack(
        self,
        session: SandboxSession,
        static: StaticScanResult,
        seeding_unresolved: list[SinkInfo],
        canaries: CanarySet,
    ) -> tuple[_Confirmed, BaselineResult]:
        async with self._stage_time("attack"):
            result = await self._llm_call(
                lambda: generate_attack_plan(
                    self._llm,
                    self._bundle,
                    static,
                    redactor=self._redactor,
                    credentials=self._credentials,
                    resource_ids=self._resource_ids,
                    canary_file_path=CANARY_FILE_PATH,
                )
            )
            plan = validate_attack_plan(result.plan, routes=static.endpoints, on_drop=_log_drop)
            attacks = self._runnable_attacks(plan.attacks, static)
            smoke = [self._with_credentials(item) for item in plan.benign_smoke_requests]
            baseline = await promote_smoke_requests(
                session, fixture_smoke_requests=self._smoke_requests, llm_smoke_requests=smoke
            )
            self._baseline = baseline
            specs = _with_variants(attacks)
            responses = await _probe(session, specs)
            confirmed = _confirm(specs, responses, canaries, static.dangerous_sinks)
            rounds = 1
            unresolved = result.unresolved_sinks
            completions = [result.completion]
            missing = uncovered_sinks(static.dangerous_sinks, confirmed.exploits, static.endpoints)
            if missing and self._can_retry_attack(confirmed):
                # Round one is a finding of its own: a failed extra round keeps it.
                self._confirmed = confirmed
                rounds = 2
                extra = await self._llm_call(
                    lambda: generate_attack_plan(
                        self._llm,
                        self._bundle,
                        static,
                        redactor=self._redactor,
                        credentials=self._credentials,
                        resource_ids=self._resource_ids,
                        canary_file_path=CANARY_FILE_PATH,
                        sinks=missing,
                        transcripts=self._exchanges(specs, responses),
                    )
                )
                second = validate_attack_plan(
                    extra.plan, routes=static.endpoints, on_drop=_log_drop
                )
                second_attacks = self._runnable_attacks(second.attacks, static)
                sent = {spec.model_dump_json() for spec in specs}
                fresh = [
                    spec
                    for spec in _with_variants(second_attacks)
                    if spec.model_dump_json() not in sent
                ]
                attacks += second_attacks
                specs += fresh
                responses += await _probe(session, fresh)
                confirmed = _confirm(specs, responses, canaries, static.dangerous_sinks)
                self._confirmed = confirmed
                unresolved = _merge_sinks(unresolved, extra.unresolved_sinks)
                completions.append(extra.completion)

        self._confirmed = confirmed
        self._state.unresolved_sinks = _merge_sinks(seeding_unresolved, unresolved)
        self._state.transcripts = self._transcripts(baseline, confirmed)
        attack_count = len({spec.model_dump_json() for spec in attacks})
        await self._end(
            "attack",
            "COMPLETED",
            f"{rounds} round(s), {attack_count} attacks and {len(specs) - attack_count} variants "
            f"sent, {len(confirmed.proofs)} captured a canary, "
            f"{len(baseline.promoted)} benign requests promoted",
            model=completions[-1].model,
            input_tokens=_total([item.input_tokens for item in completions]),
            output_tokens=_total([item.output_tokens for item in completions]),
        )
        return confirmed, baseline

    def _can_retry_attack(self, confirmed: _Confirmed) -> bool:
        """Whether the budget allows one more round and still leaves a call for the patch."""
        reserve = 1 if confirmed.proofs else 0
        return self._budget.remaining_seconds > 0 and self._budget.llm_calls_left > reserve

    def _exchanges(
        self, specs: Sequence[HttpAttackSpec], responses: Sequence[ProbeResult]
    ) -> list[HttpTranscript]:
        """The redacted responses of one round, for the prompt of the next one."""
        return [
            build_transcript(
                response, redactor=self._redactor, phase="exploit", vuln_class=spec.vuln_class
            )
            for spec, response in zip(specs, responses, strict=True)
            if 100 <= response.status <= 599
        ]

    def _runnable_attacks(
        self, attacks: Sequence[HttpAttackSpec], static: StaticScanResult
    ) -> list[HttpAttackSpec]:
        """Keep the attacks of seedable classes and give IDOR attacks tenant A's credentials."""
        allowed = self._testable if static.dangerous_sinks else ALL_CLASSES
        return [
            self._with_credentials(attack) if attack.vuln_class == "idor" else attack
            for attack in attacks
            if attack.vuln_class in allowed
        ]

    def _with_credentials[R: HttpRequestSpec](self, request: R) -> R:
        """Tenant A's headers, added where the request has no header of that name."""
        present = {name.lower() for name in request.headers}
        added = {k: v for k, v in self._credentials.items() if k.lower() not in present}
        if not added:
            return request
        return request.model_copy(update={"headers": {**request.headers, **added}})

    def _transcripts(self, baseline: BaselineResult, confirmed: _Confirmed) -> list[HttpTranscript]:
        """The redacted proof of the run: the baseline and the captured exploits."""
        transcripts = [
            build_transcript(item.response, redactor=self._redactor, phase="baseline")
            for item in baseline.promoted[:MAX_BASELINE_TRANSCRIPTS]
            if 100 <= item.response.status <= 599
        ]
        for spec, response in confirmed.proofs[:MAX_EXPLOIT_TRANSCRIPTS]:
            if 100 <= response.status <= 599:
                transcripts.append(
                    build_transcript(
                        response,
                        redactor=self._redactor,
                        phase="exploit",
                        vuln_class=spec.vuln_class,
                    )
                )
        return transcripts

    def _verify_transcripts(
        self, exploits: Sequence[HttpAttackSpec], responses: Sequence[ProbeResult]
    ) -> list[HttpTranscript]:
        """The redacted replay of the last verification, in the order of the exploits.

        Same count and body limits as the exploit transcripts, so a client can
        pair each attack with its replay.
        """
        return [
            build_transcript(
                response,
                redactor=self._redactor,
                phase="verify",
                vuln_class=spec.vuln_class,
            )
            for spec, response in zip(
                exploits[:MAX_EXPLOIT_TRANSCRIPTS],
                responses[:MAX_EXPLOIT_TRANSCRIPTS],
                strict=True,
            )
            if 100 <= response.status <= 599
        ]

    async def _no_exploit(self, baseline: BaselineResult) -> _Outcome:
        """Nothing captured a canary: a pass, capped by the baseline."""
        await self._skip_patch_stages("no exploit was confirmed")
        unresolved = self._state.unresolved_sinks
        reason = (
            f"{len(unresolved)} flagged sink(s) were not attacked, so this run found nothing "
            "about them"
            if unresolved
            else None
        )
        verdict, review = cap_verdict("PASS_NO_EXPLOIT_CONFIRMED", baseline, review_reason=reason)
        return _Outcome(verdict, review_reason=review)

    # --- remediation and verification ----------------------------------------

    async def _patch_loop(
        self,
        session: SandboxSession,
        static: StaticScanResult,
        confirmed: _Confirmed,
        baseline: BaselineResult,
        canaries: CanarySet,
    ) -> _Outcome:
        feedback: str | None = None
        best: tuple[PatchResult, DualOracleResult, str | None] | None = None
        attempts = 0
        previous: SandboxSession | None = session
        while self._budget.can_start_patch_attempt():
            attempts = self._budget.record_patch_attempt()
            proposed = await self._propose(static, confirmed, canaries, feedback, attempts)
            if isinstance(proposed, str):
                feedback = proposed
                continue
            patched, card = proposed
            oracle, observed = await self._verify(
                patched, confirmed, baseline, canaries, previous, attempts
            )
            previous = None
            if patch_is_verified(oracle):
                return _Outcome(
                    "PATCHED_VERIFIED",
                    unified_diff=patched.unified_diff,
                    impact_card=_with_proof(card, confirmed, oracle),
                    oracle_result=oracle,
                )
            feedback = _feedback(
                oracle, observed, confirmed.exploits, baseline, self._owner_read, self._redactor
            )
            if best is None or _passing_checks(oracle) >= _passing_checks(best[1]):
                best = (patched, oracle, feedback)
        return await self._unverified(attempts, feedback, best)

    async def _propose(
        self,
        static: StaticScanResult,
        confirmed: _Confirmed,
        canaries: CanarySet,
        failure: str | None,
        attempt: int,
    ) -> tuple[PatchResult, ImpactCard] | str:
        """One patch the lint accepts, or the reason that this attempt produced none."""
        await self._begin("remediation", f"attempt {attempt}")
        try:
            async with self._stage_time("remediation"):
                result = await self._llm_call(
                    lambda: propose_patch(
                        self._llm,
                        self._bundle,
                        static,
                        confirmed=confirmed.sinks,
                        redactor=self._redactor,
                        transcripts=self._state.transcripts,
                        failure_reason=failure,
                    )
                )
        except RemediatorError as error:
            return await self._refused(attempt, f"the patch agent's answer was refused: {error}")
        try:
            patched = apply_edits(self._bundle, result.proposal.edits)
        except PatchError as error:
            return await self._refused(attempt, f"the edits could not be applied: {error}")
        lint = lint_patch(
            self._bundle,
            patched.bundle,
            payloads=_payloads(confirmed.exploits),
            canary_values=list(canaries.values.values()),
        )
        if not lint.ok:
            return await self._refused(attempt, " ".join(lint.reasons))
        completion = result.completion
        await self._end(
            "remediation",
            "COMPLETED",
            f"attempt {attempt}",
            model=completion.model,
            input_tokens=completion.input_tokens,
            output_tokens=completion.output_tokens,
        )
        return patched, result.proposal.impact_card

    async def _refused(self, attempt: int, reason: str) -> str:
        """Record an attempt without a usable patch and hand its reason to the next one."""
        await self._end("remediation", "FAILED", f"attempt {attempt}: {reason}")
        return reason

    async def _verify(
        self,
        patched: PatchResult,
        confirmed: _Confirmed,
        baseline: BaselineResult,
        canaries: CanarySet,
        previous: SandboxSession | None,
        attempt: int,
    ) -> tuple[DualOracleResult, list[ProbeResult]]:
        runner = self._runner
        if runner is None:
            raise RuntimeError("a patch was verified before sandbox 1 started")
        await self._begin("verification", f"attempt {attempt}")
        observed: list[ProbeResult] = []
        attack_responses: list[ProbeResult] = []
        self._state.verify_transcripts = []
        try:
            async with self._stage_time("verification"):
                result = await verify_patch(
                    _ObservingRunner(runner, observed),
                    patched.bundle,
                    exploits=confirmed.exploits,
                    baseline=baseline,
                    previous_canaries=canaries,
                    redactor=self._redactor,
                    owner_read=self._owner_read,
                    previous_session=previous,
                    attack_responses=attack_responses,
                )
        except SandboxUnavailableError:
            await self._end("verification", "FAILED", "no sandbox is available")
            raise DegradedError(
                "SANDBOX_UNAVAILABLE", "the sandbox for the patched target could not start"
            ) from None
        if attack_responses:
            self._state.verify_transcripts = self._verify_transcripts(
                confirmed.exploits, attack_responses
            )
        verified = patch_is_verified(result)
        await self._end(
            "verification",
            "COMPLETED" if verified else "FAILED",
            f"attempt {attempt}" + ("" if verified else ": not verified"),
        )
        return result, observed

    async def _unverified(
        self,
        attempts: int,
        feedback: str | None,
        best: tuple[PatchResult, DualOracleResult, str | None] | None,
    ) -> _Outcome:
        """No attempt passed gate 2: leave the best diff for a human, marked unverified."""
        if self._traces["verification"].status == "PENDING":
            await self._skip("verification", "no patch reached verification")
        detail = best[2] if best is not None else feedback
        out_of_time = (
            self._budget.patch_attempts_left > 0 and not self._budget.can_start_patch_attempt()
        )
        if attempts == 0:
            reason = "the time or the budget that was left did not allow a patch attempt"
        elif out_of_time:
            reason = (
                f"the time that was left could not finish another patch attempt after "
                f"{attempts} attempt(s); the diff is unverified: {detail}"
            )
        else:
            reason = (
                f"no patch passed verification after {attempts} attempt(s); "
                f"the diff is unverified: {detail}"
            )
        patched, oracle, _ = best if best is not None else (None, None, None)
        return _Outcome(
            "NEEDS_HUMAN_REVIEW",
            review_reason=reason,
            unified_diff=patched.unified_diff if patched else None,
            oracle_result=oracle,
        )

    # --- budget, time and the model ------------------------------------------

    async def _llm_call[T](self, call: Callable[[], Awaitable[T]]) -> T:
        """Count one call, and count a provider error or a success after it."""
        self._budget.record_llm_call()
        try:
            result = await call()
        except LLMProviderError:
            self._budget.record_provider_error()
            raise
        self._budget.record_provider_success()
        return result

    @contextlib.asynccontextmanager
    async def _stage_time(self, stage: StageName) -> AsyncIterator[None]:
        """Give the stage its share of the time, and end the scan when it runs over."""
        try:
            self._budget.check_time()
        except ScanTimeoutError:
            raise ScanTimeoutError(
                f"the {stage} stage ran out of the scan's time", stage=stage
            ) from None
        try:
            async with asyncio.timeout(self._budget.stage_allotment(stage)):
                yield
        except TimeoutError:
            raise ScanTimeoutError(
                f"the {stage} stage used its share of the time", stage=stage
            ) from None

    # --- outcomes ------------------------------------------------------------

    async def _handle_error(self, error: Exception) -> _Outcome:
        """Map an internal exception to an honest outcome, keeping any finding."""
        reason = degraded_reason(error)
        if reason is None:
            error_id = uuid.uuid4().hex[:12]
            LOGGER.exception("the pipeline failed (id=%s)", error_id)
            detail = f"an unexpected pipeline error (id {error_id})"
            status: ScanStatus = "FAILED"
        else:
            if isinstance(error, DegradedError):
                text = error.review_reason
            elif isinstance(error, ScanTimeoutError) and error.stage is not None:
                text = str(error)
            else:
                text = review_reason(reason)
            detail = self._redactor.redact(text)
            status = "COMPLETED"
        if self._confirmed is not None and self._confirmed.proofs:
            finding = (
                f"{len(self._confirmed.proofs)} exploit request(s) captured a canary before "
                f"the scan failed: {detail}"
            )
            await self._close_open_stages("FAILED", finding)
            if self._baseline is not None:
                with contextlib.suppress(Exception):
                    self._state.transcripts = self._transcripts(self._baseline, self._confirmed)
            return _Outcome("NEEDS_HUMAN_REVIEW", status=status, review_reason=finding)
        await self._close_open_stages("FAILED", detail)
        return _Outcome(
            "ERROR_DEGRADED" if reason is not None else None,
            status=status,
            degraded_reason=reason,
            review_reason=detail,
        )

    async def _skip_patch_stages(self, detail: str) -> None:
        for stage in ("remediation", "verification"):
            await self._skip(stage, detail)

    async def _close_open_stages(self, status: StageStatus, detail: str) -> None:
        """End what was running and skip what never started, so no stage is left open."""
        for stage in STAGES[:-1]:
            current = self._traces[stage].status
            if current == "RUNNING":
                await self._end(stage, status, detail)
            elif current == "PENDING":
                await self._skip(stage, "the scan ended before this stage")

    async def _close_sessions(self) -> None:
        """Close every sandbox that is still open."""
        sessions, self._sessions = self._sessions, []
        for session in sessions:
            with contextlib.suppress(Exception):
                await session.close()

    async def _write_ledger(self, outcome: _Outcome) -> ScanResponse:
        """Write the ledger last, for every outcome, and attach the digest."""
        await self._close_open_stages("FAILED", "the scan ended")
        await self._begin("ledger")
        await self._set("ledger", "COMPLETED", None, emit=False)
        response = self._response(outcome)
        try:
            digest = await self._ledger.append(response)
        except Exception:
            error_id = uuid.uuid4().hex[:12]
            LOGGER.exception("the ledger could not be written (id=%s)", error_id)
            await self._end("ledger", "FAILED", "the ledger could not be written")
            if outcome.verdict == "PASS_NO_EXPLOIT_CONFIRMED":
                outcome = _Outcome(
                    None,
                    status="FAILED",
                    review_reason=f"the ledger could not be written (id {error_id})",
                )
            return self._response(outcome, status="FAILED")
        await self._emit(self._traces["ledger"])
        return response.model_copy(update={"run_digest": digest})

    def _response(self, outcome: _Outcome, *, status: ScanStatus | None = None) -> ScanResponse:
        degraded = outcome.verdict == "ERROR_DEGRADED"
        mode: ExecutionMode | None = (
            "DEGRADED_STATIC_ONLY" if degraded else self._state.execution_mode
        )
        return ScanResponse(
            scan_id=self._scan_id,
            status=status or outcome.status,
            execution_mode=mode,
            verdict=outcome.verdict,
            degraded_reason=outcome.degraded_reason,
            stages=[self._traces[stage] for stage in STAGES],
            static_result=self._state.static_result,
            impact_card=outcome.impact_card,
            unified_diff=outcome.unified_diff,
            oracle_result=outcome.oracle_result,
            transcripts=[*self._state.transcripts, *self._state.verify_transcripts],
            unresolved_sinks=self._state.unresolved_sinks,
            review_reason=outcome.review_reason,
        )

    # --- the trace ------------------------------------------------------------

    async def _begin(self, stage: StageName, detail: str | None = None) -> None:
        self._started[stage] = self._clock()
        await self._set(stage, "RUNNING", detail)

    async def _end(
        self,
        stage: StageName,
        status: StageStatus,
        detail: str | None,
        *,
        model: str | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
    ) -> None:
        started = self._started.get(stage)
        latency = None if started is None else round((self._clock() - started) * 1000)
        await self._set(
            stage,
            status,
            detail,
            latency_ms=latency,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

    async def _skip(self, stage: StageName, detail: str) -> None:
        await self._set(stage, "SKIPPED", detail)

    async def _set(
        self,
        stage: StageName,
        status: StageStatus,
        detail: str | None,
        *,
        latency_ms: int | None = None,
        model: str | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        emit: bool = True,
    ) -> None:
        trace = StageTrace(
            stage=stage,
            status=status,
            latency_ms=latency_ms,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            detail=detail,
        )
        self._traces[stage] = trace
        if emit:
            await self._emit(trace)

    async def _emit(self, trace: StageTrace) -> None:
        """Hand a trace to the callback. The callback can never stop the scan."""
        if self._on_stage is None:
            return
        try:
            outcome = self._on_stage(trace)
            if inspect.isawaitable(outcome):
                await outcome
        except Exception:
            LOGGER.exception("the stage callback failed")


# --- helpers ---------------------------------------------------------------------


def _log_drop(drop: DroppedRequest) -> None:
    LOGGER.info("an attack was dropped by the guard", extra={"reason": drop.reason})


def _with_variants(attacks: Sequence[HttpAttackSpec]) -> list[HttpAttackSpec]:
    """The attacks first, then their variants, each request once."""
    specs: list[HttpAttackSpec] = []
    seen: set[str] = set()
    candidates = [*attacks, *(variant for attack in attacks for variant in build_variants(attack))]
    for spec in candidates:
        key = spec.model_dump_json()
        if key not in seen:
            seen.add(key)
            specs.append(spec)
    return specs


async def _probe(session: SandboxSession, specs: Sequence[HttpAttackSpec]) -> list[ProbeResult]:
    """Send the requests of the attacks and insist on one response for each."""
    if not specs:
        return []
    fields = set(HttpRequestSpec.model_fields)
    requests = [HttpRequestSpec.model_validate(spec.model_dump(include=fields)) for spec in specs]
    results = await session.probe(requests)
    if len(results) != len(requests):
        raise RuntimeError(
            f"the sandbox returned {len(results)} responses for {len(requests)} requests"
        )
    return results


def _confirm(
    specs: Sequence[HttpAttackSpec],
    responses: Sequence[ProbeResult],
    canaries: CanarySet,
    sinks: Sequence[SinkInfo],
) -> _Confirmed:
    """Keep the requests that captured a canary of sandbox 1, and the sinks of their classes."""
    proofs = [
        (spec, response)
        for spec, response in zip(specs, responses, strict=True)
        if captured_canaries([response], canaries)
    ]
    classes = {spec.vuln_class for spec, _ in proofs}
    return _Confirmed(proofs=proofs, sinks=[s for s in sinks if s.vuln_class in classes])


def _merge_sinks(first: Sequence[SinkInfo], second: Sequence[SinkInfo]) -> list[SinkInfo]:
    """Every sink once, in the order they were found."""
    merged: dict[tuple[str, int, str], SinkInfo] = {}
    for sink in [*first, *second]:
        merged.setdefault((sink.file, sink.line, sink.call), sink)
    return list(merged.values())


def _total(counts: Sequence[int | None]) -> int | None:
    """The sum of the token counts, or `None` when one of them is unknown."""
    if any(count is None for count in counts):
        return None
    return sum(count for count in counts if count is not None)


def _payloads(exploits: Sequence[HttpAttackSpec]) -> list[str]:
    """The literal text of the exploits, for the lint that refuses a filter on one string."""
    texts: list[str] = []
    for exploit in exploits:
        texts.append(exploit.path)
        texts.extend(exploit.query.values())
        texts.extend(item for item in (exploit.body or {}).values() if isinstance(item, str))
    return texts


def _with_proof(card: ImpactCard, confirmed: _Confirmed, oracle: DualOracleResult) -> ImpactCard:
    """The card with the claim that only the harness may make.

    The model may not say that the patch was verified. The harness says it after
    the new sandbox decided, in words that count what was checked.
    """
    claim = (
        f"Verified in a fresh sandbox with new canary values: {len(confirmed.proofs)} exploit "
        f"request(s) no longer read a secret, and {oracle.promoted_smoke_count} benign "
        "request(s) behave as before."
    )
    summary = f"{card.sandbox_proof_summary} {claim}".strip()
    return card.model_copy(update={"sandbox_proof_summary": summary})


class _ObservingRunner:
    """Forward a runner to `verify_patch` and keep its probes for retry feedback."""

    def __init__(self, runner: SandboxRunner, observed: list[ProbeResult]) -> None:
        self._runner = runner
        self._observed = observed

    @property
    def mode(self) -> ExecutionMode:
        return self._runner.mode

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> SandboxSession:
        session = await self._runner.start(bundle, canaries)
        return _ObservingSession(session, self._observed)


class _ObservingSession:
    """A sandbox session that records the responses of its probes, never their secrets."""

    def __init__(self, session: SandboxSession, observed: list[ProbeResult]) -> None:
        self._session = session
        self._observed = observed

    async def health(self) -> int:
        return await self._session.health()

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        results = await self._session.probe(requests)
        self._observed.extend(results)
        return results

    async def close(self) -> None:
        await self._session.close()


def _passing_checks(oracle: DualOracleResult) -> int:
    """How many of the four deterministic checks the patch passed."""
    return sum(
        (
            oracle.boot_ok,
            oracle.health_status == HEALTH_OK,
            oracle.exploit_blocked,
            oracle.smoke_tests_passed,
        )
    )


def _feedback(
    oracle: DualOracleResult,
    observed: Sequence[ProbeResult],
    exploits: Sequence[HttpAttackSpec],
    baseline: BaselineResult,
    owner_read: OwnerRead | None,
    redactor: Redactor,
) -> str:
    """Concrete feedback for the next attempt: check, request, expected and actual status.

    `observed` holds the responses of `verify_patch` in probe order: the promoted
    smoke requests, the optional owner read, then the exploits. Only the request
    line and the status are used, and the whole result goes through the redactor.
    """
    reason = oracle.failure_reason or "the patch did not pass every check"
    attack_offset = len(baseline.requests) + (1 if owner_read is not None else 0)

    exploit_match = re.search(r"exploit request (\d+)", reason)
    smoke_match = re.search(r"benign request (\d+)", reason)
    if exploit_match is not None:
        index = int(exploit_match[1])
        spec = exploits[index] if index < len(exploits) else None
        position = attack_offset + index
        response = observed[position] if position < len(observed) else None
        request = _request_line(spec, redactor) if spec is not None else "the exploit request"
        expected = "status < 500 and no captured canary"
        actual = f"status {response.status}" if response is not None else "no response"
        if "still reads a secret" in reason:
            actual += " and a captured canary"
    elif smoke_match is not None:
        index = int(smoke_match[1])
        response = observed[index] if index < len(observed) else None
        source = response.request if response is not None else None
        if source is None and index < len(baseline.requests):
            source = baseline.requests[index]
        request = _request_line(source, redactor) if source is not None else "the benign request"
        before = baseline.responses[index].status if index < len(baseline.responses) else 200
        expected = f"status {before} and the same JSON shape as before the patch"
        actual = f"status {response.status}" if response is not None else "no response"
    elif "health route" in reason:
        request, expected, actual = "GET /health", "status 200", f"status {oracle.health_status}"
    elif "owner" in reason and owner_read is not None:
        position = len(baseline.requests)
        response = observed[position] if position < len(observed) else None
        request = _request_line(owner_read.request, redactor)
        expected = "2xx with the owner's own secret"
        actual = f"status {response.status}" if response is not None else "no response"
    else:
        request = "the patched application"
        expected = "a healthy application with a stable benign baseline"
        actual = reason

    return redactor.redact(
        f"failed check: {reason}; request: {request}; expected: {expected}; actual: {actual}"
    )


def _request_line(request: HttpRequestSpec | None, redactor: Redactor) -> str:
    """The redacted method, path and query of a request, without its headers."""
    if request is None:
        return "the request"
    line = f"{request.method} {request.path}"
    if request.query:
        line += "?" + "&".join(f"{key}={value}" for key, value in request.query.items())
    if request.body is not None:
        line += " " + json.dumps(request.body, sort_keys=True)
    return redactor.redact(line)
