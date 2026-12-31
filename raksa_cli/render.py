"""Render the result of `raksa check` for a terminal or as JSON."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

from raksa_core.hints import render_hint
from raksa_core.redaction import Redactor
from raksa_core.report import render_json
from raksa_core.schemas import DependencyCheckResult, ScanResponse, StageTrace, StaticScanResult

__all__ = [
    "FEEDBACK_NOTE",
    "plain",
    "render_check",
    "render_check_json",
    "render_gate",
    "render_gate_json",
    "render_stage",
]

FEEDBACK_NOTE = "Raksa check: feedback only, not the merge gate."


def render_check(
    scan: StaticScanResult,
    dependencies: DependencyCheckResult | None,
    *,
    unchecked: Sequence[str] = (),
) -> str:
    """Render a readable report with `file:line` for every finding."""
    redactor = Redactor()
    sections = [FEEDBACK_NOTE]

    if unchecked:
        sections.append("\nNot checked: " + ", ".join(unchecked))

    sinks = scan.dangerous_sinks
    if sinks:
        sections.append(f"\nPossible issues ({len(sinks)}):")
        for sink in sinks:
            sections.append("")
            sections.append(redactor.redact(render_hint(sink)))
    elif not unchecked:
        sections.append("\nNo dangerous calls found.")

    if scan.bandit_findings:
        sections.append(f"\nBandit findings ({len(scan.bandit_findings)}):")
        for finding in scan.bandit_findings:
            message = redactor.redact(finding.message)
            sections.append(f"{finding.file}:{finding.line} [{finding.test_id}] {message}")

    if dependencies is not None:
        notable = [item for item in dependencies.packages if item.status != "VERIFIED"]
        if notable:
            sections.append("\nDependencies:")
            for item in notable:
                sections.append(f"  {item.name}: {item.status}")

    return plain("\n".join(sections))


def render_check_json(
    scan: StaticScanResult,
    dependencies: DependencyCheckResult | None,
    *,
    unchecked: Sequence[str] = (),
) -> str:
    """Render the static scan and the dependency check as one JSON document.

    The feedback note and any files that could not be checked travel with the
    two shared results.
    """
    payload = {
        "note": FEEDBACK_NOTE,
        "not_checked": list(unchecked),
        "static_scan": scan.model_dump(mode="json"),
        "dependency_check": (
            dependencies.model_dump(mode="json") if dependencies is not None else None
        ),
    }
    return json.dumps(payload, indent=2, sort_keys=True)


# Everything but a newline and a tab: escape sequences of a terminal start with a control
# character, and scanned code, paths and model text are untrusted.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]")

# nosec B105: a verdict name is not a password; bandit reacts to the word "PASS".
_HEADLINE: dict[str, str] = {  # nosec B105
    "PASS_NO_EXPLOIT_CONFIRMED": "PASS: no exploit was confirmed in this run.",
    "BLOCKED_EXPLOIT_CONFIRMED": "BLOCKED: an exploit was confirmed. Do not merge this change.",
    "PATCHED_VERIFIED": "PATCHED_VERIFIED: an exploit was confirmed and the patch below stops it.",
    "NEEDS_HUMAN_REVIEW": "NEEDS_HUMAN_REVIEW: this run could not decide.",
    "ERROR_DEGRADED": "ERROR_DEGRADED: the checks did not finish. This is not a pass.",
}

# Green is reserved for the only exit-0 verdict. A verified patch still blocks
# (exit 1) until a human applies it, so it gets an Amber Action Required badge.
_BADGE: dict[str, str] = {  # nosec B105: a verdict badge is not a password.
    "PASS_NO_EXPLOIT_CONFIRMED": "GREEN — Pass (exit 0)",
    "BLOCKED_EXPLOIT_CONFIRMED": "RED — Blocked (exit 1) — Exploit Confirmed",
    "PATCHED_VERIFIED": (
        "AMBER — Action Required — Blocked (exit 1) — Verified Patch Ready to Apply"
    ),
    "NEEDS_HUMAN_REVIEW": "AMBER — Action Required — Blocked (exit 1) — Needs Human Review",
    "ERROR_DEGRADED": "ORANGE — Degraded (exit 2) — Checks Did Not Finish",
}


def plain(text: str) -> str:
    """Text that is safe to print: control characters become a visible mark."""
    return _CONTROL.sub("?", text)


def render_stage(trace: StageTrace) -> str:
    """One progress line for a stage, for stderr."""
    parts = [f"raksa gate: {trace.stage}: {trace.status.lower()}"]
    if trace.latency_ms is not None:
        parts.append(f"({trace.latency_ms} ms)")
    if trace.detail:
        parts.append(f"- {trace.detail}")
    return plain(" ".join(parts))


def render_gate(scan: ScanResponse, *, redactor: Redactor) -> str:
    """Render the result of a gate run for a terminal.

    The text goes to stdout. It redacts first, then removes control characters.
    """
    scan = ScanResponse.model_validate(redactor.redact_value(scan.model_dump()))
    lines = [_HEADLINE.get(scan.verdict or "", "NO VERDICT: the run failed. This is not a pass.")]
    badge = _BADGE.get(scan.verdict or "")
    if badge is not None:
        lines.insert(0, badge)
    if scan.degraded_reason:
        lines.append(f"Reason: {scan.degraded_reason}")
    if scan.review_reason:
        lines.append(f"Review: {scan.review_reason}")
    if scan.execution_mode:
        lines.append(f"Execution mode: {scan.execution_mode}")
    if scan.impact_card:
        lines += ["", "Risk:", scan.impact_card.risk_plain_english]
        lines += ["", "Proof:", scan.impact_card.sandbox_proof_summary]
        lines += ["", "Why the fix is safe:", scan.impact_card.why_fix_is_safe]
    if scan.oracle_result:
        oracle = scan.oracle_result
        lines += [
            "",
            "Verification: "
            f"exploit blocked={oracle.exploit_blocked}, canary leaked={oracle.canary_leaked}, "
            f"normal requests passed={oracle.smoke_tests_passed}",
        ]
        if oracle.failure_reason:
            lines.append(f"Failure: {oracle.failure_reason}")
    if scan.unified_diff:
        lines += ["", "Patch:", scan.unified_diff.rstrip("\n")]
    if scan.unresolved_sinks:
        lines += ["", f"Unresolved sinks ({len(scan.unresolved_sinks)}), not tested:"]
        lines += [
            f"  {sink.file}:{sink.line} [{sink.vuln_class}] {sink.call}"
            for sink in scan.unresolved_sinks
        ]
    if scan.run_digest:
        lines += ["", f"Run digest: {scan.run_digest}"]
    return plain("\n".join(lines))


def render_gate_json(scan: ScanResponse, *, redactor: Redactor) -> str:
    """The scan response as JSON, the same document as the `--report` JSON file."""
    return render_json(scan, redactor=redactor).rstrip("\n")
