"""Build the shareable HTTP proof from a raw probe result.

A `ProbeResult` is what the sandbox sends back: it can contain the canary
value of the scan, the credentials of the target, and an entire response body.
None of that may reach the remediation agent, the ledger or the report. This
module is the single boundary that turns a probe result into an
`HttpTranscript`, the only form those stages ever receive.

The rules (from the issue):

* every string in the request and the response goes through the `Redactor` of
  the scan, so a captured canary becomes ``[CANARY_CAPTURED]`` and every other
  secret becomes ``[REDACTED]``, including their encoded forms;
* the response body is cut to 4 KB around the capture and the cut is marked
  with ``[BODY_CUT]``;
* ``Authorization``, ``Cookie`` and ``Set-Cookie`` header values are removed
  (their names stay, so the proof still shows that such a header existed).

Redaction runs on the **whole** body before the cut, and again on the cut
result. Cutting first would split a capture that sits on the 4 KB boundary and
leave parts of it in the transcript.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from typing import Final

from raksa_core.redaction import CANARY_CAPTURED, REDACTED, Redactor
from raksa_core.sandbox.base import ProbeResult
from raksa_core.schemas import (
    HttpRequestSpec,
    HttpTranscript,
    TranscriptPhase,
    VulnClass,
)

__all__ = ["BODY_CUT_MARKER", "MAX_BODY_BYTES", "build_transcript"]

#: The largest response body a transcript carries, in UTF-8 bytes, markers included.
MAX_BODY_BYTES: Final = 4096

#: The marker placed wherever bytes were dropped from the response body.
BODY_CUT_MARKER: Final = "[BODY_CUT]"

#: Header names whose values are never kept, whatever their casing.
_SENSITIVE_HEADERS: Final = frozenset(
    {"authorization", "cookie", "proxy-authorization", "set-cookie", "x-api-key"}
)

#: A run of base64 or base64url characters, as inside a JWT or a JSON envelope.
_BASE64_RUN: Final = re.compile(r"[A-Za-z0-9+/_-]{16,}")

_CAPTURE_BYTES: Final = CANARY_CAPTURED.encode("ascii")
_MARKER_BYTES: Final = BODY_CUT_MARKER.encode("ascii")


def build_transcript(
    probe: ProbeResult,
    *,
    redactor: Redactor,
    phase: TranscriptPhase,
    vuln_class: VulnClass | None = None,
) -> HttpTranscript:
    """Turn one probe result into the redacted proof shared with downstream stages.

    `redactor` is mandatory and belongs to the running scan: without it the
    function cannot silently produce an unredacted transcript. A probe that
    never got an HTTP response (status outside 100-599) has no transcript.
    """
    if not 100 <= probe.status <= 599:
        raise ValueError("a probe without an HTTP status cannot become a transcript")

    safe = _EmbeddedRedactor(redactor)
    return HttpTranscript(
        request=_redact_request(probe.request, safe),
        status=probe.status,
        headers=_redact_headers(probe.headers, safe),
        body=_redact_body(probe.body, safe),
        phase=phase,
        vuln_class=vuln_class,
    )


class _EmbeddedRedactor(Redactor):
    """Wrap the scan's redactor so nested values also lose embedded encodings."""

    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self._scan = redactor

    def redact(self, text: str) -> str:
        """Redact direct forms with the shared redactor, then base64/JWT blobs."""
        return _redact_embedded(self._scan.redact(text), self._scan)


def _redact_embedded(text: str, redactor: Redactor) -> str:
    """Remove secrets carried inside a larger base64 or JWT blob.

    A canary can be encoded together with surrounding JSON at a different
    alignment than the encodings the shared redactor knows. Decoding each
    base64-looking run and redacting its text closes that gap without letting
    the target control the output format.
    """
    if not text:
        return text

    def replace(match: re.Match[str]) -> str:
        run = match.group()
        padded = run + "=" * (-len(run) % 4)
        for alphabet in (padded, padded.replace("-", "+").replace("_", "/")):
            try:
                decoded = base64.b64decode(alphabet, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            cleaned = redactor.redact(decoded)
            if cleaned != decoded:
                return CANARY_CAPTURED if CANARY_CAPTURED in cleaned else REDACTED
        return run

    return _BASE64_RUN.sub(replace, text)


def _redact_request(request: HttpRequestSpec, redactor: Redactor) -> HttpRequestSpec:
    """Redact every part of the request, including nested body values."""
    return HttpRequestSpec(
        method=redactor.redact(request.method),
        path=redactor.redact(request.path),
        headers=_redact_headers(request.headers, redactor),
        query={
            redactor.redact(key): redactor.redact(value) for key, value in request.query.items()
        },
        body=redactor.redact_value(request.body) if request.body is not None else None,
    )


def _redact_headers(headers: Mapping[str, str], redactor: Redactor) -> dict[str, str]:
    """Redact header names and values, and strip credential header values."""
    result: dict[str, str] = {}
    for name, value in headers.items():
        redacted = redactor.redact(value)
        if name.strip().lower() in _SENSITIVE_HEADERS:
            # A captured canary is the proof of the exploit; keep its marker
            # rather than downgrading it to the generic redaction marker.
            redacted = CANARY_CAPTURED if CANARY_CAPTURED in redacted else REDACTED
        result[redactor.redact(name)] = redacted
    return result


def _redact_body(body: str, redactor: Redactor) -> str:
    """Redact the whole body, cut it around the capture, then redact again."""
    full = redactor.redact(body)
    cut = _cut_body(full)
    return redactor.redact(cut)


def _cut_body(body: str) -> str:
    """Keep at most MAX_BODY_BYTES bytes around the capture, marking any cut."""
    data = body.encode("utf-8")
    if len(data) <= MAX_BODY_BYTES:
        return body

    capture = data.find(_CAPTURE_BYTES)
    center = capture + len(_CAPTURE_BYTES) // 2 if capture >= 0 else 0
    # Reserve both markers up front: which sides end up cut cannot then change
    # the size of the result, so it always stays within MAX_BODY_BYTES.
    budget = MAX_BODY_BYTES - 2 * len(_MARKER_BYTES)
    start = max(0, center - budget // 2)
    end = min(len(data), start + budget)
    start = max(0, end - budget)
    # Dropping an incomplete UTF-8 character at an edge keeps the output valid
    # and no longer than the budget.
    excerpt = data[start:end].decode("utf-8", errors="ignore")
    prefix = BODY_CUT_MARKER if start > 0 else ""
    suffix = BODY_CUT_MARKER if end < len(data) else ""
    return f"{prefix}{excerpt}{suffix}"
