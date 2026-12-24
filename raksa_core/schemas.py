"""Shared Pydantic contracts.

Every component exchanges these models and nothing else. Changing a field here
is a contract change: do it in its own pull request, before the code that needs it.
"""

from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

ExecutionMode = Literal["LIVE_DOCKER_SANDBOX", "LIVE_DAYTONA_SANDBOX", "DEGRADED_STATIC_ONLY"]
Verdict = Literal[
    "PASS_NO_EXPLOIT_CONFIRMED",
    "BLOCKED_EXPLOIT_CONFIRMED",
    "PATCHED_VERIFIED",
    "NEEDS_HUMAN_REVIEW",
    "ERROR_DEGRADED",
]
DegradedReason = Literal[
    "UNSUPPORTED_DEPENDENCIES",
    "SANDBOX_BOOT_ERROR",
    "UNSEEDABLE_DYNAMIC_CHECK",
    "SANDBOX_UNAVAILABLE",
    "LLM_PROVIDER_ERROR",
    "SCAN_TIMEOUT",
]
ScanStatus = Literal["QUEUED", "RUNNING", "COMPLETED", "FAILED"]
VulnClass = Literal["idor", "sqli", "cmdi", "path_traversal"]
TranscriptPhase = Literal["baseline", "exploit", "verify"]
CanaryType = Literal["tenant_b", "sqlite_secret", "file_canary", "in_memory_marker"]
PackageState = Literal["VERIFIED", "HALLUCINATED_404", "UNVERIFIED_OFFLINE", "SKIPPED_NON_PYPI"]
StageName = Literal["recon", "attack", "remediation", "verification", "ledger"]
StageStatus = Literal["PENDING", "RUNNING", "COMPLETED", "SKIPPED", "FAILED"]
Severity = Literal["LOW", "MEDIUM", "HIGH"]


class Contract(BaseModel):
    """Base for every shared model: unknown fields are an error, not a surprise."""

    model_config = ConfigDict(extra="forbid")


class TargetBundle(Contract):
    """The source code under test."""

    files: dict[str, str] = Field(min_length=1)
    entry_file: str
    changed_lines: dict[str, list[int]] | None = None
    fixture_id: str | None = None

    @model_validator(mode="after")
    def _entry_file_is_in_the_bundle(self) -> Self:
        if self.entry_file not in self.files:
            raise ValueError(f"entry_file {self.entry_file!r} is not one of the bundled files")
        return self


# --- Stage 1: static recon ---------------------------------------------------


class EndpointInfo(Contract):
    """A route found in the source."""

    file: str
    line: int
    method: str
    path: str
    handler: str
    params: list[str] = Field(default_factory=list)
    auth_dependencies: list[str] = Field(default_factory=list)


class SinkInfo(Contract):
    """A dangerous call that untrusted input may reach."""

    file: str
    line: int
    vuln_class: VulnClass
    call: str
    handler: str | None = None


class BanditFinding(Contract):
    file: str
    line: int
    test_id: str
    severity: Severity
    confidence: Severity
    message: str


class StaticScanResult(Contract):
    endpoints: list[EndpointInfo] = Field(default_factory=list)
    dangerous_sinks: list[SinkInfo] = Field(default_factory=list)
    bandit_findings: list[BanditFinding] = Field(default_factory=list)
    missing_deps: list[str] = Field(default_factory=list)


class PackageStatus(Contract):
    name: str
    status: PackageState


class DependencyCheckResult(Contract):
    packages: list[PackageStatus] = Field(default_factory=list)


# --- Stage 2: attack ---------------------------------------------------------


class HttpRequestSpec(Contract):
    method: str
    path: str
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] | None = None


class HttpAttackSpec(HttpRequestSpec):
    vuln_class: VulnClass
    target_canary_type: CanaryType


class AttackPlan(Contract):
    attacks: list[HttpAttackSpec] = Field(default_factory=list)
    benign_smoke_requests: list[HttpRequestSpec] = Field(default_factory=list)


class HttpTranscript(Contract):
    """One HTTP exchange, as proof.

    The headers and the body are the redacted ones: secrets and canaries must
    never reach a transcript, a report or a dashboard. The producer is
    responsible for redacting before it builds this model.
    """

    request: HttpRequestSpec
    status: int = Field(ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    phase: TranscriptPhase
    vuln_class: VulnClass | None = None


# --- Stage 3: remediation ----------------------------------------------------


class SearchReplaceEdit(Contract):
    file_path: str
    search: str = Field(min_length=1)
    replace: str


class ImpactCard(Contract):
    """The explanation shown to a developer with no security background."""

    risk_plain_english: str
    sandbox_proof_summary: str
    why_fix_is_safe: str


class PatchProposal(Contract):
    edits: list[SearchReplaceEdit] = Field(min_length=1)
    impact_card: ImpactCard


# --- Stage 4: verification ---------------------------------------------------


class DualOracleResult(Contract):
    boot_ok: bool
    health_status: int
    exploit_blocked: bool
    canary_leaked: bool
    smoke_tests_passed: bool
    promoted_smoke_count: int = Field(ge=0)
    failure_reason: str | None = None


# --- Scan envelope -----------------------------------------------------------


class StageTrace(Contract):
    stage: StageName
    status: StageStatus
    latency_ms: int | None = None
    model: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    detail: str | None = None


class ScanResponse(Contract):
    scan_id: str
    status: ScanStatus
    execution_mode: ExecutionMode | None = None
    verdict: Verdict | None = None
    degraded_reason: DegradedReason | None = None
    stages: list[StageTrace] = Field(default_factory=list)
    static_result: StaticScanResult | None = None
    impact_card: ImpactCard | None = None
    unified_diff: str | None = None
    oracle_result: DualOracleResult | None = None
    run_digest: str | None = None
    transcripts: list[HttpTranscript] = Field(default_factory=list)
    unresolved_sinks: list[SinkInfo] = Field(default_factory=list)
    review_reason: str | None = None

    @model_validator(mode="after")
    def _degraded_fields_agree(self) -> Self:
        """A degraded run can never carry a verdict that looks like a live one."""
        degraded = (
            self.degraded_reason is not None,
            self.verdict == "ERROR_DEGRADED",
            self.execution_mode == "DEGRADED_STATIC_ONLY",
        )
        if any(degraded) and not all(degraded):
            raise ValueError(
                "degraded_reason, verdict=ERROR_DEGRADED and "
                "execution_mode=DEGRADED_STATIC_ONLY must be set together"
            )
        return self

    @model_validator(mode="after")
    def _verdict_carries_its_evidence(self) -> Self:
        """A verdict only means something when the evidence behind it is present."""
        reason = (self.review_reason or "").strip()
        diff = (self.unified_diff or "").strip()
        if self.verdict == "NEEDS_HUMAN_REVIEW" and not reason:
            raise ValueError("verdict=NEEDS_HUMAN_REVIEW requires review_reason")
        if self.verdict == "PATCHED_VERIFIED":
            if not diff:
                raise ValueError("verdict=PATCHED_VERIFIED requires unified_diff")
            oracle = self.oracle_result
            if oracle is None:
                raise ValueError("verdict=PATCHED_VERIFIED requires oracle_result")
            if not (
                oracle.boot_ok
                and oracle.exploit_blocked
                and not oracle.canary_leaked
                and oracle.smoke_tests_passed
            ):
                raise ValueError("verdict=PATCHED_VERIFIED requires every oracle check to pass")
        if self.verdict == "PASS_NO_EXPLOIT_CONFIRMED" and self.unresolved_sinks and not reason:
            # The pass only says that this run found nothing. Sinks nobody
            # attacked stay open, so the pass must say why.
            raise ValueError(
                "a pass with unresolved_sinks requires review_reason: "
                "PASS_NO_EXPLOIT_CONFIRMED only means that this run found nothing"
            )
        return self
