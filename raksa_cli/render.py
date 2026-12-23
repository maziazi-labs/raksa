"""Render the result of `raksa check` for a terminal or as JSON."""

from __future__ import annotations

import json
from collections.abc import Sequence

from raksa_core.hints import render_hint
from raksa_core.redaction import Redactor
from raksa_core.schemas import DependencyCheckResult, StaticScanResult

__all__ = ["FEEDBACK_NOTE", "render_check", "render_check_json"]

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

    return "\n".join(sections)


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
