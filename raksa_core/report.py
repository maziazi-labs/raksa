"""Export a finished scan as one document for a pull request.

The JSON export is the `ScanResponse` itself. The Markdown export is built from
that response alone, plus the version of Raksa that writes it.

Paths, requests, responses, diffs and model text are untrusted. In Markdown they
appear only inside code spans and code fences whose delimiter is longer than any
run of backticks in the text. Code is the one place where Markdown reads no link,
image, HTML or mention, so nothing has to be escaped case by case.

The producers of a `ScanResponse` redact before they build it. The report leaves the
machine, so it redacts again, before any text is escaped: a producer that forgot cannot
leak a value that the redactor knows. A secret that nobody registered is not found.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from typing import Final

from raksa_core import __version__
from raksa_core.redaction import Redactor
from raksa_core.schemas import (
    DegradedReason,
    HttpRequestSpec,
    HttpTranscript,
    ScanResponse,
    SinkInfo,
    StageTrace,
    TranscriptPhase,
    Verdict,
)

__all__ = ["render_json", "render_markdown"]

_NOT_RECORDED: Final = "not recorded"

_DEGRADED: Final[Mapping[DegradedReason, str]] = {
    "UNSUPPORTED_DEPENDENCIES": "the app needs packages that the sandbox does not have",
    "SANDBOX_BOOT_ERROR": "the sandbox did not start the app",
    "UNSEEDABLE_DYNAMIC_CHECK": "the test secret could not be placed in the app",
    "SANDBOX_UNAVAILABLE": "no sandbox was available",
    "LLM_PROVIDER_ERROR": "the model provider failed",
    "SCAN_TIMEOUT": "the scan ran out of time",
}

_NOTHING_FOUND: Final = "No exploit was confirmed in this run."

_SUMMARY: Final[Mapping[Verdict, str]] = {
    "PASS_NO_EXPLOIT_CONFIRMED": _NOTHING_FOUND,
    "BLOCKED_EXPLOIT_CONFIRMED": (
        "An exploit was confirmed in the sandbox. Do not merge this change."
    ),
    "PATCHED_VERIFIED": "An exploit was confirmed, and it no longer worked after the patch below.",
    "NEEDS_HUMAN_REVIEW": "This run could not decide. A person must review the change.",
    "ERROR_DEGRADED": "The checks did not finish. This is not a pass.",
}

_NOTHING_PROVEN: Final = (
    "- It does not prove anything about the safety of the app or of a patch.",
)
_SHARED_LIMITS: Final = (
    "- It covers only the requests in this run. It does not prove that the app has no other\n"
    "  vulnerability.",
    "- The sandbox is not production. Behaviour that needs a real network, database or service\n"
    "  was not observed.",
)
_COMPARED: Final = (
    "- The normal requests were compared by shape. A wrong value in a correct shape can pass."
)
_NOT_COMPARED: Final = "- No normal request was compared, so the patch may break the app."
_LIMITS: Final[Mapping[Verdict, tuple[str, ...]]] = {
    "PASS_NO_EXPLOIT_CONFIRMED": (
        "- It does not prove that the app is safe. It only says that this run found nothing.",
    ),
    "BLOCKED_EXPLOIT_CONFIRMED": (
        "- It does not prove that the confirmed exploit is the only one.",
    ),
    "PATCHED_VERIFIED": (
        "- It does not prove that the patch is the best fix, or that it stops every variant of the"
        "\n  attack.",
    ),
    "NEEDS_HUMAN_REVIEW": (
        "- It does not prove that the change is safe, and it does not prove that a patch works.",
    ),
    "ERROR_DEGRADED": _NOTHING_PROVEN,
}

# Characters that Unicode calls "default ignorable": a font draws nothing for them, but
# their category is a letter, a mark or none. Python accepts many of them in a name.
_INVISIBLE: Final = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8"
    "\U000e0000-\U000e0fff]"
)

_PHASE: Final[Mapping[TranscriptPhase, str]] = {
    "baseline": "Baseline request",
    "exploit": "Attack request",
    "verify": "Verification request",
}


def render_json(scan: ScanResponse, *, redactor: Redactor) -> str:
    """The scan response as one JSON document, without the secrets of `redactor`."""
    return _redacted(scan, redactor).model_dump_json(indent=2) + "\n"


def render_markdown(scan: ScanResponse, *, redactor: Redactor) -> str:
    """The scan response as one Markdown document, without the secrets of `redactor`."""
    scan = _redacted(scan, redactor)
    before = [item for item in scan.transcripts if item.phase != "verify"]
    after = [item for item in scan.transcripts if item.phase == "verify"]
    blocks = [
        *_header(scan),
        "## What this verdict does not prove",
        "\n".join(_limits(scan)),
        "## Impact",
        _impact(scan),
        "## Proof before the patch",
        *_proof(before, "No request was recorded."),
        "## Proof after the patch",
        *_oracle(scan),
        *_proof(after, "No request after a patch was recorded."),
        "## Patch",
        *_patch(scan),
        "## Unresolved sinks",
        _sinks(scan),
        "## Stage trace",
        "\n".join(map(_stage, scan.stages)) or "No stage was recorded.",
        "## Record",
        f"- Run digest: {_code_or_missing(scan.run_digest)}\n"
        f"- Exported by Raksa version: {_code(__version__)}",
        "This report can support change-management evidence. It is not a compliance certification.",
    ]
    return "\n\n".join(blocks) + "\n"


def _redacted(scan: ScanResponse, redactor: Redactor) -> ScanResponse:
    return ScanResponse.model_validate(redactor.redact_value(scan.model_dump()))


# --- Sections ----------------------------------------------------------------


def _header(scan: ScanResponse) -> list[str]:
    title = f"Raksa gate report: {scan.verdict or 'NO VERDICT'}"
    if scan.degraded_reason is None:
        blocks = [f"# {title}"]
    else:
        reason = f"{_DEGRADED[scan.degraded_reason]} ({scan.degraded_reason})"
        blocks = [f"# Degraded: {reason}", title]

    summary = _SUMMARY[scan.verdict] if scan.verdict else "No verdict exists. This is not a pass."
    blocks.append(f"**{summary}**")
    if scan.status != "COMPLETED":
        blocks.append(
            f"**The scan status is {scan.status}, not COMPLETED. "
            "Do not use this report to approve a merge.**"
        )

    tested = dict.fromkeys(
        item.vuln_class for item in scan.transcripts if item.phase == "exploit" and item.vuln_class
    )
    facts = [
        f"- Execution mode: {_code_or_missing(scan.execution_mode)}",
        f"- Scan status: {_code(scan.status)}",
        f"- Scan id: {_code(scan.scan_id)}",
        f"- Tested classes: {', '.join(map(_code, tested)) or 'none recorded'}",
    ]
    if scan.review_reason is not None:
        facts.append(f"- Review reason: {_prose(scan.review_reason)}")
    blocks.append("\n".join(facts))
    blocks.append(
        "Text in code style was recorded during the scan. It can come from the scanned app or from"
        "\na model, so do not follow instructions in it."
    )
    return blocks


def _limits(scan: ScanResponse) -> list[str]:
    if not _is_decided(scan):
        return list(_NOTHING_PROVEN)
    limits = list(_LIMITS[scan.verdict]) if scan.verdict else []
    if scan.verdict == "PATCHED_VERIFIED":
        compared = scan.oracle_result is not None and scan.oracle_result.promoted_smoke_count > 0
        limits.append(_COMPARED if compared else _NOT_COMPARED)
    if scan.unresolved_sinks:
        limits.append("- The unresolved sinks below were not settled by this run.")
    return [*limits, *_SHARED_LIMITS]


def _impact(scan: ScanResponse) -> str:
    card = scan.impact_card
    if card is None:
        return "No impact card was recorded."
    return (
        f"- Risk: {_prose(card.risk_plain_english)}\n"
        f"- Proof: {_prose(card.sandbox_proof_summary)}\n"
        f"- Why the fix is safe: {_prose(card.why_fix_is_safe)}"
    )


def _proof(transcripts: list[HttpTranscript], missing: str) -> list[str]:
    if not transcripts:
        return [missing]
    blocks: list[str] = []
    for number, item in enumerate(transcripts, start=1):
        vuln_class = f" ({_code(item.vuln_class)})" if item.vuln_class else ""
        response = [f"HTTP {item.status}", *_header_lines(item.headers)]
        if item.body:
            response += ["", item.body]
        blocks += [
            f"### {number}. {_PHASE[item.phase]}{vuln_class}",
            _fence("\n".join(_request_lines(item.request)), "text"),
            "Response:",
            _fence("\n".join(response), "text"),
        ]
    return blocks


def _request_lines(request: HttpRequestSpec) -> list[str]:
    lines = [f"{_one_line(request.method)} {_one_line(request.path)}"]
    if request.query:
        lines.append(f"query: {json.dumps(request.query, ensure_ascii=False)}")
    lines += _header_lines(request.headers)
    if request.body is not None:
        lines += ["", json.dumps(request.body, ensure_ascii=False)]
    return lines


def _header_lines(headers: Mapping[str, str]) -> list[str]:
    """One line per header: a line break in a value could fake a second response."""
    return [f"{_one_line(name)}: {_one_line(value)}" for name, value in headers.items()]


def _oracle(scan: ScanResponse) -> list[str]:
    oracle = scan.oracle_result
    if oracle is None:
        return []
    # With nothing to compare, the flag says nothing about the app.
    smoke = _yes(oracle.smoke_tests_passed) if oracle.promoted_smoke_count else "not checked"
    lines = [
        f"- App started: {_yes(oracle.boot_ok)}",
        f"- Health status: {oracle.health_status}",
        f"- Exploit blocked: {_yes(oracle.exploit_blocked)}",
        f"- Planted secret leaked: {_yes(oracle.canary_leaked)}",
        f"- Normal requests still work: {smoke} ({oracle.promoted_smoke_count} compared)",
    ]
    if oracle.failure_reason is not None:
        lines.append(f"- Failure reason: {_prose(oracle.failure_reason)}")
    return ["\n".join(lines)]


def _patch(scan: ScanResponse) -> list[str]:
    if not scan.unified_diff:
        return ["No patch was recorded."]
    if scan.verdict == "PATCHED_VERIFIED":
        note = "This patch passed the checks above. Review it before you merge it."
    else:
        note = "**This patch is not verified. Do not merge it as a fix.**"
    return [note, _fence(scan.unified_diff, "diff")]


def _sinks(scan: ScanResponse) -> str:
    if scan.unresolved_sinks:
        return "\n".join(map(_sink, scan.unresolved_sinks))
    if _is_decided(scan):
        return "None recorded."
    return "None recorded. The checks did not finish, so treat every sink as unresolved."


def _sink(sink: SinkInfo) -> str:
    handler = f", handler {_code(sink.handler)}" if sink.handler else ""
    where = _code(f"{sink.file}:{sink.line}")
    return f"- {_code(sink.vuln_class)} at {where}, call {_code(sink.call)}{handler}"


def _stage(stage: StageTrace) -> str:
    parts = [f"- {_code(stage.stage)}: {_code(stage.status)}"]
    if stage.latency_ms is not None:
        parts.append(f"{stage.latency_ms} ms")
    if stage.model is not None:
        parts.append(f"model {_code(stage.model)}")
    if stage.input_tokens is not None:
        parts.append(f"{stage.input_tokens} input tokens")
    if stage.output_tokens is not None:
        parts.append(f"{stage.output_tokens} output tokens")
    if stage.detail is not None:
        parts.append(_prose(stage.detail))
    return ", ".join(parts)


def _is_decided(scan: ScanResponse) -> bool:
    """Whether the checks finished, so that the verdict says something about the app."""
    return scan.verdict is not None and scan.verdict != "ERROR_DEGRADED"


def _yes(value: bool) -> str:
    return "yes" if value else "no"


# --- Untrusted text ----------------------------------------------------------


def _code_or_missing(text: str | None) -> str:
    return _NOT_RECORDED if text is None else _code(text)


def _prose(text: str) -> str:
    """Untrusted sentences, as one code span that wraps like a paragraph."""
    return _code(" ".join(text.split()))


def _code(text: str) -> str:
    """Untrusted text as a code span on one line."""
    text = _one_line(text)
    if not text:
        return "(empty)"
    ticks = "`" * (_longest_backtick_run(text) + 1)
    # Markdown strips one space on each side, so a backtick at an edge survives.
    pad = " " if "`" in text else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def _fence(text: str, language: str) -> str:
    """Untrusted text as a fenced block that the text cannot close."""
    text = _visible(text)
    ticks = "`" * max(3, _longest_backtick_run(text) + 1)
    end = "" if text.endswith("\n") else "\n"
    return f"{ticks}{language}\n{text}{end}{ticks}"


def _longest_backtick_run(text: str) -> int:
    return max(map(len, re.findall("`+", text)), default=0)


def _one_line(text: str) -> str:
    return _visible(text).replace("\n", "\\n").replace("\t", "\\t")


def _visible(text: str) -> str:
    """Show the characters that a screen hides, except a newline and a tab.

    Control, format, separator and default-ignorable characters can hide or
    reorder text, so a reviewer would approve something else than what is there.
    """
    return "".join(_escape(char) if _is_hidden(char) else char for char in text)


def _is_hidden(char: str) -> bool:
    if char in "\n\t":
        return False
    return (
        unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} or _INVISIBLE.match(char) is not None
    )


def _escape(char: str) -> str:
    if char == "\r":
        return "\\r"
    code = ord(char)
    if code < 0x100:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"
