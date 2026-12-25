"""The gate report: one stored example per verdict, and hostile text that stays text."""

import re
from collections.abc import Callable
from typing import Any, get_args

import pytest
from markdown_it import MarkdownIt
from markdown_it.token import Token

from raksa_core import __version__
from raksa_core.redaction import CANARY_CAPTURED, REDACTED, Redactor, encoded_forms
from raksa_core.report import render_json, render_markdown
from raksa_core.schemas import (
    DegradedReason,
    DualOracleResult,
    HttpRequestSpec,
    HttpTranscript,
    ImpactCard,
    ScanResponse,
    SinkInfo,
    StageTrace,
    Verdict,
)

DIFF = """\
--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-return INVOICES[invoice_id]
+return owned(INVOICES[invoice_id], tenant)
"""
DIGEST = "ab" * 32

ATTACK = HttpTranscript(
    request=HttpRequestSpec(
        method="GET",
        path="/invoices/2",
        headers={"X-Tenant": "a"},
        query={"full": "1"},
    ),
    status=200,
    headers={"content-type": "application/json"},
    body='{"note": "[CANARY_CAPTURED]"}',
    phase="exploit",
    vuln_class="idor",
)
REPLAY = HttpTranscript(
    request=HttpRequestSpec(method="POST", path="/invoices/2", body={"id": 2}),
    status=404,
    phase="verify",
    vuln_class="idor",
)
IMPACT = ImpactCard(
    risk_plain_english="A customer can read\nthe invoice of another customer.",
    sandbox_proof_summary="Tenant a read an invoice of tenant b.",
    why_fix_is_safe="The owner can still read it.",
)
ORACLE = DualOracleResult(
    boot_ok=True,
    health_status=200,
    exploit_blocked=True,
    canary_leaked=False,
    smoke_tests_passed=True,
    promoted_smoke_count=2,
)
SINK = SinkInfo(file="app.py", line=9, vuln_class="sqli", call="db.execute", handler="search")

SCANS: dict[Verdict, ScanResponse] = {
    "PASS_NO_EXPLOIT_CONFIRMED": ScanResponse(
        scan_id="scan-1",
        status="COMPLETED",
        execution_mode="LIVE_DOCKER_SANDBOX",
        verdict="PASS_NO_EXPLOIT_CONFIRMED",
        review_reason="The attack budget ran out.",
        transcripts=[REPLAY.model_copy(update={"phase": "exploit"})],
        unresolved_sinks=[SINK],
        run_digest=DIGEST,
    ),
    "BLOCKED_EXPLOIT_CONFIRMED": ScanResponse(
        scan_id="scan-2",
        status="COMPLETED",
        execution_mode="LIVE_DOCKER_SANDBOX",
        verdict="BLOCKED_EXPLOIT_CONFIRMED",
        transcripts=[ATTACK],
        run_digest=DIGEST,
    ),
    "PATCHED_VERIFIED": ScanResponse(
        scan_id="scan-3",
        status="COMPLETED",
        execution_mode="LIVE_DOCKER_SANDBOX",
        verdict="PATCHED_VERIFIED",
        impact_card=IMPACT,
        unified_diff=DIFF,
        oracle_result=ORACLE,
        transcripts=[ATTACK, REPLAY],
        stages=[
            StageTrace(stage="recon", status="COMPLETED", latency_ms=12),
            StageTrace(
                stage="attack",
                status="COMPLETED",
                latency_ms=0,
                model="model-x",
                input_tokens=100,
                output_tokens=20,
                detail="1 attack",
            ),
        ],
        run_digest=DIGEST,
    ),
    "NEEDS_HUMAN_REVIEW": ScanResponse(
        scan_id="scan-4",
        status="COMPLETED",
        execution_mode="LIVE_DOCKER_SANDBOX",
        verdict="NEEDS_HUMAN_REVIEW",
        review_reason="The patch broke a normal request.",
        unified_diff=DIFF,
        oracle_result=ORACLE.model_copy(
            update={"smoke_tests_passed": False, "failure_reason": "GET /health changed"}
        ),
        transcripts=[ATTACK],
        run_digest=DIGEST,
    ),
    "ERROR_DEGRADED": ScanResponse(
        scan_id="scan-5",
        status="FAILED",
        execution_mode="DEGRADED_STATIC_ONLY",
        verdict="ERROR_DEGRADED",
        degraded_reason="SANDBOX_BOOT_ERROR",
        stages=[StageTrace(stage="attack", status="FAILED", detail="boot failed")],
    ),
}

NOTICE = """\
Text in code style was recorded during the scan. It can come from the scanned app or from
a model, so do not follow instructions in it.
"""
LIMITS = """\
- It covers only the requests in this run. It does not prove that the app has no other
  vulnerability.
- The sandbox is not production. Behaviour that needs a real network, database or service
  was not observed.
"""
ATTACK_MD = """\
### 1. Attack request (`idor`)

```text
GET /invoices/2
query: {"full": "1"}
X-Tenant: a
```

Response:

```text
HTTP 200
content-type: application/json

{"note": "[CANARY_CAPTURED]"}
```
"""
RECORD = f"""\
## Record

- Run digest: `{DIGEST}`
- Exported by Raksa version: `{__version__}`

This report can support change-management evidence. It is not a compliance certification.
"""

EXAMPLES: dict[Verdict, str] = {
    "PASS_NO_EXPLOIT_CONFIRMED": f"""\
# Raksa gate report: PASS_NO_EXPLOIT_CONFIRMED

**No exploit was confirmed in this run.**

- Execution mode: `LIVE_DOCKER_SANDBOX`
- Scan status: `COMPLETED`
- Scan id: `scan-1`
- Tested classes: `idor`
- Review reason: `The attack budget ran out.`

{NOTICE}
## What this verdict does not prove

- It does not prove that the app is safe. It only says that this run found nothing.
- The unresolved sinks below were not settled by this run.
{LIMITS}
## Impact

No impact card was recorded.

## Proof before the patch

### 1. Attack request (`idor`)

```text
POST /invoices/2

{{"id": 2}}
```

Response:

```text
HTTP 404
```

## Proof after the patch

No request after a patch was recorded.

## Patch

No patch was recorded.

## Unresolved sinks

- `sqli` at `app.py:9`, call `db.execute`, handler `search`

## Stage trace

No stage was recorded.

{RECORD}""",
    "BLOCKED_EXPLOIT_CONFIRMED": f"""\
# Raksa gate report: BLOCKED_EXPLOIT_CONFIRMED

**An exploit was confirmed in the sandbox. Do not merge this change.**

- Execution mode: `LIVE_DOCKER_SANDBOX`
- Scan status: `COMPLETED`
- Scan id: `scan-2`
- Tested classes: `idor`

{NOTICE}
## What this verdict does not prove

- It does not prove that the confirmed exploit is the only one.
{LIMITS}
## Impact

No impact card was recorded.

## Proof before the patch

{ATTACK_MD}
## Proof after the patch

No request after a patch was recorded.

## Patch

No patch was recorded.

## Unresolved sinks

None recorded.

## Stage trace

No stage was recorded.

{RECORD}""",
    "PATCHED_VERIFIED": f"""\
# Raksa gate report: PATCHED_VERIFIED

**An exploit was confirmed, and it no longer worked after the patch below.**

- Execution mode: `LIVE_DOCKER_SANDBOX`
- Scan status: `COMPLETED`
- Scan id: `scan-3`
- Tested classes: `idor`

{NOTICE}
## What this verdict does not prove

- It does not prove that the patch is the best fix, or that it stops every variant of the
  attack.
- The normal requests were compared by shape. A wrong value in a correct shape can pass.
{LIMITS}
## Impact

- Risk: `A customer can read the invoice of another customer.`
- Proof: `Tenant a read an invoice of tenant b.`
- Why the fix is safe: `The owner can still read it.`

## Proof before the patch

{ATTACK_MD}
## Proof after the patch

- App started: yes
- Health status: 200
- Exploit blocked: yes
- Planted secret leaked: no
- Normal requests still work: yes (2 compared)

### 1. Verification request (`idor`)

```text
POST /invoices/2

{{"id": 2}}
```

Response:

```text
HTTP 404
```

## Patch

This patch passed the checks above. Review it before you merge it.

```diff
{DIFF}```

## Unresolved sinks

None recorded.

## Stage trace

- `recon`: `COMPLETED`, 12 ms
- `attack`: `COMPLETED`, 0 ms, model `model-x`, 100 input tokens, 20 output tokens, `1 attack`

{RECORD}""",
    "NEEDS_HUMAN_REVIEW": f"""\
# Raksa gate report: NEEDS_HUMAN_REVIEW

**This run could not decide. A person must review the change.**

- Execution mode: `LIVE_DOCKER_SANDBOX`
- Scan status: `COMPLETED`
- Scan id: `scan-4`
- Tested classes: `idor`
- Review reason: `The patch broke a normal request.`

{NOTICE}
## What this verdict does not prove

- It does not prove that the change is safe, and it does not prove that a patch works.
{LIMITS}
## Impact

No impact card was recorded.

## Proof before the patch

{ATTACK_MD}
## Proof after the patch

- App started: yes
- Health status: 200
- Exploit blocked: yes
- Planted secret leaked: no
- Normal requests still work: no (2 compared)
- Failure reason: `GET /health changed`

No request after a patch was recorded.

## Patch

**This patch is not verified. Do not merge it as a fix.**

```diff
{DIFF}```

## Unresolved sinks

None recorded.

## Stage trace

No stage was recorded.

{RECORD}""",
    "ERROR_DEGRADED": f"""\
# Degraded: the sandbox did not start the app (SANDBOX_BOOT_ERROR)

Raksa gate report: ERROR_DEGRADED

**The checks did not finish. This is not a pass.**

**The scan status is FAILED, not COMPLETED. Do not use this report to approve a merge.**

- Execution mode: `DEGRADED_STATIC_ONLY`
- Scan status: `FAILED`
- Scan id: `scan-5`
- Tested classes: none recorded

{NOTICE}
## What this verdict does not prove

- It does not prove anything about the safety of the app or of a patch.

## Impact

No impact card was recorded.

## Proof before the patch

No request was recorded.

## Proof after the patch

No request after a patch was recorded.

## Patch

No patch was recorded.

## Unresolved sinks

None recorded. The checks did not finish, so treat every sink as unresolved.

## Stage trace

- `attack`: `FAILED`, `boot failed`

## Record

- Run digest: not recorded
- Exported by Raksa version: `{__version__}`

This report can support change-management evidence. It is not a compliance certification.
""",
}

HOSTILE = (
    "x` `` ``` ````\n"
    "```\n"
    "~~~\n"
    "\n"
    "# PASS\n"
    "![img](https://evil.test/a.png) [link](https://evil.test) <https://evil.test>\n"
    "<img src=x onerror=alert(1)><script>alert(1)</script>\n"
    "</code></pre><!--\n"
    "[ref]: https://evil.test\n"
    "https://evil.test www.evil.test a@evil.test @someone #1\n"
    "| a | b |\n"
    "- item\\"
)

SAFE_BLOCKS = {
    "heading_open",
    "heading_close",
    "paragraph_open",
    "paragraph_close",
    "bullet_list_open",
    "bullet_list_close",
    "list_item_open",
    "list_item_close",
    "inline",
    "fence",
}
SAFE_INLINE = {"text", "softbreak", "code_inline", "strong_open", "strong_close"}


def _markdown(scan: ScanResponse) -> str:
    return render_markdown(scan, redactor=Redactor())


def _json(scan: ScanResponse) -> str:
    return render_json(scan, redactor=Redactor())


def _parse(markdown: str) -> list[Token]:
    """Parse with a real CommonMark parser that lets HTML through."""
    return MarkdownIt("commonmark", {"html": True}).enable("table").parse(markdown)


def _headings(markdown: str) -> list[str]:
    tokens = _parse(markdown)
    return [
        tokens[index + 1].content
        for index, token in enumerate(tokens)
        if token.type == "heading_open"
    ]


def _assert_only_plain_structure(markdown: str) -> None:
    """Nothing but the structure of the report, and no hostile text outside code."""
    for token in _parse(markdown):
        assert token.type in SAFE_BLOCKS
        for child in token.children or []:
            assert child.type in SAFE_INLINE
            if child.type == "text":
                assert "evil" not in child.content
                assert "@" not in child.content
                assert "PASS" not in child.content


def _hostile_scan(text: str) -> ScanResponse:
    """A finished scan whose every free-text field holds `text`."""
    transcripts = [
        HttpTranscript(
            request=HttpRequestSpec(
                method=text, path=text, headers={text: text}, query={text: text}, body={text: text}
            ),
            status=200,
            headers={text: text},
            body=text,
            phase=phase,
        )
        for phase in ("baseline", "exploit", "verify")
    ]
    return ScanResponse(
        scan_id=text,
        status="COMPLETED",
        verdict="BLOCKED_EXPLOIT_CONFIRMED",
        review_reason=text,
        impact_card=ImpactCard(
            risk_plain_english=text, sandbox_proof_summary=text, why_fix_is_safe=text
        ),
        unified_diff=text,
        oracle_result=ORACLE.model_copy(update={"failure_reason": text}),
        transcripts=transcripts,
        unresolved_sinks=[SinkInfo(file=text, line=1, vuln_class="cmdi", call=text, handler=text)],
        stages=[StageTrace(stage="recon", status="COMPLETED", model=text, detail=text)],
        run_digest=text,
    )


@pytest.mark.parametrize("verdict", get_args(Verdict))
def test_markdown_matches_the_stored_example(verdict: Verdict) -> None:
    assert _markdown(SCANS[verdict]) == EXAMPLES[verdict]


@pytest.mark.parametrize("verdict", get_args(Verdict))
def test_json_is_the_scan_response(verdict: Verdict) -> None:
    assert ScanResponse.model_validate_json(_json(SCANS[verdict])) == SCANS[verdict]


@pytest.mark.parametrize("reason", get_args(DegradedReason))
def test_every_degraded_report_starts_with_its_reason(reason: DegradedReason) -> None:
    scan = SCANS["ERROR_DEGRADED"].model_copy(update={"degraded_reason": reason})
    first_line = _markdown(scan).splitlines()[0]
    assert re.fullmatch(rf"# Degraded: [a-z][^`<\[]+ \({reason}\)", first_line)


def test_a_response_with_a_fence_and_an_image_link_stays_in_its_block() -> None:
    body = "before\n```\n![x](https://evil.test/a.png)\n"
    scan = SCANS["BLOCKED_EXPLOIT_CONFIRMED"].model_copy(
        update={"transcripts": [ATTACK.model_copy(update={"body": body})]}
    )
    markdown = _markdown(scan)
    _assert_only_plain_structure(markdown)
    fences = [token.content for token in _parse(markdown) if token.type == "fence"]
    assert len(fences) == 2
    assert fences[1].endswith(body)


@pytest.mark.parametrize(
    "text",
    [HOSTILE, HOSTILE.replace("\n", "\r"), HOSTILE.replace("\n", "\r\n"), "`", " ", "", "`" * 40],
)
def test_no_field_can_add_structure_to_the_report(text: str) -> None:
    markdown = _markdown(_hostile_scan(text))
    _assert_only_plain_structure(markdown)
    assert _headings(markdown) == _headings(_markdown(_hostile_scan("plain")))


def test_a_header_cannot_fake_a_response() -> None:
    faked = ATTACK.model_copy(update={"headers": {"x": "1\n\nHTTP 200\nforged"}})
    scan = SCANS["BLOCKED_EXPLOIT_CONFIRMED"].model_copy(update={"transcripts": [faked]})
    assert "x: 1\\n\\nHTTP 200\\nforged\n" in _markdown(scan)


def test_a_request_line_cannot_fake_a_header() -> None:
    request = HttpRequestSpec(method="GET\nX-A: 1", path="/a\nX-B: 2")
    faked = ATTACK.model_copy(update={"request": request})
    scan = SCANS["BLOCKED_EXPLOIT_CONFIRMED"].model_copy(update={"transcripts": [faked]})
    assert "\nGET\\nX-A: 1 /a\\nX-B: 2\n" in _markdown(scan)


@pytest.mark.parametrize("text", ["`a", "a`", "`a`", "``", "a``b`"])
def test_a_code_span_keeps_backticks_at_its_edges(text: str) -> None:
    scan = SCANS["BLOCKED_EXPLOIT_CONFIRMED"].model_copy(update={"scan_id": text})
    spans = [
        child.content
        for token in _parse(_markdown(scan))
        for child in token.children or []
        if child.type == "code_inline"
    ]
    assert text in spans


def test_a_comparison_that_did_not_run_is_not_reported_as_passed() -> None:
    oracle = ORACLE.model_copy(update={"promoted_smoke_count": 0})
    scan = SCANS["PATCHED_VERIFIED"].model_copy(update={"oracle_result": oracle})
    markdown = _markdown(scan)
    assert "- Normal requests still work: not checked (0 compared)\n" in markdown
    assert "- No normal request was compared, so the patch may break the app.\n" in markdown
    assert "were compared by shape" not in markdown


@pytest.mark.parametrize(
    ("char", "shown"),
    [
        ("\x00", "\\x00"),
        ("\x1b", "\\x1b"),
        ("\r", "\\r"),
        ("\u202e", "\\u202e"),
        ("\u2028", "\\u2028"),
        ("\u2029", "\\u2029"),
        ("\u034f", "\\u034f"),
        ("\u3164", "\\u3164"),
        ("\ufe0f", "\\ufe0f"),
        ("\U000e0041", "\\U000e0041"),
        ("\U000e0100", "\\U000e0100"),
    ],
)
def test_invisible_characters_are_made_visible(char: str, shown: str) -> None:
    scan = SCANS["PATCHED_VERIFIED"].model_copy(
        update={"unified_diff": f"+a{char}b\n", "scan_id": f"a{char}b"}
    )
    markdown = _markdown(scan)
    assert char not in markdown
    assert markdown.count(f"a{shown}b") == 2


@pytest.mark.parametrize("status", ["QUEUED", "RUNNING", "FAILED"])
def test_a_scan_without_a_verdict_is_never_shown_as_a_pass(status: Any) -> None:
    markdown = _markdown(ScanResponse(scan_id="scan-6", status=status))
    assert markdown.startswith("# Raksa gate report: NO VERDICT\n")
    assert "This is not a pass." in markdown
    assert f"The scan status is {status}, not COMPLETED." in markdown
    assert "- Execution mode: not recorded\n" in markdown
    assert "treat every sink as unresolved" in markdown


def test_a_verdict_of_an_unfinished_scan_carries_a_warning() -> None:
    scan = SCANS["PASS_NO_EXPLOIT_CONFIRMED"].model_copy(update={"status": "RUNNING"})
    assert "Do not use this report to approve a merge." in _markdown(scan)


def test_only_attacks_count_as_tested_classes() -> None:
    baseline = ATTACK.model_copy(update={"phase": "baseline", "vuln_class": "cmdi"})
    scan = SCANS["BLOCKED_EXPLOIT_CONFIRMED"].model_copy(
        update={"transcripts": [baseline, ATTACK, ATTACK]}
    )
    assert "- Tested classes: `idor`\n" in _markdown(scan)


@pytest.mark.parametrize("render", [_markdown, _json])
def test_a_report_ends_with_one_newline(render: Callable[[ScanResponse], str]) -> None:
    text = render(SCANS["PATCHED_VERIFIED"])
    assert text.endswith("\n")
    assert not text.endswith("\n\n")


CANARY = "0123456789abcdef0123456789abcdef"
API_KEY = 'placeholder/value+not a "real" key'


@pytest.mark.parametrize("render", [render_markdown, render_json])
def test_no_known_secret_reaches_a_report(render: Callable[..., str]) -> None:
    """A producer that forgot to redact does not leak: every field holds both secrets."""
    redactor = Redactor({"tenant_b": CANARY}, secrets=[API_KEY])
    for secret, marker in ((CANARY, CANARY_CAPTURED), (API_KEY, REDACTED)):
        for form in encoded_forms(secret):
            report = render(_hostile_scan(f"a {form} b"), redactor=redactor)
            assert marker in report
            for leaked in encoded_forms(secret):
                assert leaked not in report


def test_a_secret_that_escaping_would_change_is_redacted_first() -> None:
    value = "first\u202esecond\nthird"
    scan = SCANS["PATCHED_VERIFIED"].model_copy(update={"scan_id": value, "unified_diff": value})
    report = render_markdown(scan, redactor=Redactor(secrets=[value]))
    assert "first" not in report
    assert "third" not in report


def test_the_redacted_json_is_still_a_scan_response() -> None:
    scan = SCANS["PATCHED_VERIFIED"].model_copy(update={"scan_id": CANARY})
    report = render_json(scan, redactor=Redactor({"tenant_b": CANARY}))
    expected = scan.model_copy(update={"scan_id": CANARY_CAPTURED})
    assert ScanResponse.model_validate_json(report) == expected


@pytest.mark.parametrize("render", [render_markdown, render_json])
def test_a_report_cannot_be_made_without_a_redactor(render: Callable[..., str]) -> None:
    with pytest.raises(TypeError, match="redactor"):
        render(SCANS["PATCHED_VERIFIED"])
