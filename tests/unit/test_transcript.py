"""The transcript never carries a canary, a credential, or an unmarked cut."""

import base64
import json

import pytest

from raksa_core.redaction import CANARY_CAPTURED, REDACTED, Redactor, encoded_forms
from raksa_core.sandbox.base import CanarySet, ProbeResult
from raksa_core.schemas import HttpRequestSpec, ScanResponse
from raksa_core.transcript import BODY_CUT_MARKER, MAX_BODY_BYTES, build_transcript

CANARY = "0123456789abcdef0123456789abcdef"
SECOND_CANARY = 'a/b+c=d&e"f\\g h'
SECOND_VALUE = "placeholder-value-not-a-real-credential"


def _redactor() -> Redactor:
    return Redactor(
        {"tenant_b": CANARY, "file_canary": SECOND_CANARY},
        secrets=[SECOND_VALUE],
    )


def _probe(
    *,
    body: str = "",
    headers: dict[str, str] | None = None,
    request: HttpRequestSpec | None = None,
    status: int = 200,
) -> ProbeResult:
    return ProbeResult(
        request=request or HttpRequestSpec(method="GET", path="/invoices/2"),
        status=status,
        headers=headers or {},
        body=body,
    )


def _all_canary_forms() -> list[str]:
    return encoded_forms(CANARY) + encoded_forms(SECOND_CANARY)


def _assert_no_secret(text: str) -> None:
    for form in _all_canary_forms():
        assert form not in text
    assert SECOND_VALUE not in text
    assert CANARY[:8] not in text
    assert CANARY[-8:] not in text


def test_transcript_carries_the_probe_proof_without_secrets() -> None:
    transcript = build_transcript(
        _probe(body='{"secret": "' + CANARY + '"}'),
        redactor=_redactor(),
        phase="exploit",
        vuln_class="idor",
    )
    assert transcript.status == 200
    assert transcript.phase == "exploit"
    assert transcript.vuln_class == "idor"
    assert transcript.body == '{"secret": "' + CANARY_CAPTURED + '"}'
    _assert_no_secret(transcript.model_dump_json())


def test_the_transcript_is_the_only_form_a_scan_response_carries() -> None:
    transcript = build_transcript(
        _probe(
            body=f"leaked {CANARY}",
            headers={"set-cookie": f"session={CANARY}"},
            request=HttpRequestSpec(method="GET", path=f"/invoice?id={CANARY}"),
        ),
        redactor=_redactor(),
        phase="exploit",
        vuln_class="idor",
    )
    scan = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        verdict="BLOCKED_EXPLOIT_CONFIRMED",
        transcripts=[transcript],
    )
    payload = scan.model_dump_json()
    assert CANARY_CAPTURED in payload
    _assert_no_secret(payload)


@pytest.mark.parametrize("form", encoded_forms(CANARY))
def test_every_encoded_form_of_a_canary_becomes_the_capture_marker(form: str) -> None:
    transcript = build_transcript(
        _probe(body=f"prefix {form} suffix"),
        redactor=_redactor(),
        phase="exploit",
    )
    assert transcript.body == f"prefix {CANARY_CAPTURED} suffix"
    _assert_no_secret(transcript.model_dump_json())


@pytest.mark.parametrize("form", encoded_forms(SECOND_CANARY))
def test_every_encoded_form_of_a_second_canary_is_redacted(form: str) -> None:
    transcript = build_transcript(
        _probe(body=f"body {form}"),
        redactor=_redactor(),
        phase="baseline",
    )
    assert CANARY_CAPTURED in transcript.body
    _assert_no_secret(transcript.model_dump_json())


def test_no_encoded_form_survives_in_any_transcript_field() -> None:
    request = HttpRequestSpec(
        method="GET",
        path=f"/invoice?id={CANARY}",
        headers={"Authorization": f"Bearer {SECOND_VALUE}", "Cookie": f"sid={SECOND_CANARY}"},
        query={"token": SECOND_VALUE, "echo": CANARY},
        body={"nested": [{"canary": SECOND_CANARY}, SECOND_VALUE]},
    )
    headers = {
        "x-echo": CANARY,
        "x-encoded": encoded_forms(SECOND_CANARY)[-1],
        "set-cookie": f"session={CANARY}",
    }
    transcript = build_transcript(
        _probe(
            request=request,
            headers=headers,
            body=" ".join([*_all_canary_forms(), SECOND_VALUE]),
        ),
        redactor=_redactor(),
        phase="exploit",
        vuln_class="path_traversal",
    )
    payload = transcript.model_dump_json()
    assert payload.count(CANARY_CAPTURED) >= 4
    assert REDACTED in payload
    _assert_no_secret(payload)


@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "authorization",
        "Cookie",
        "Set-Cookie",
        "Proxy-Authorization",
        "X-Api-Key",
    ],
)
def test_credential_header_values_are_removed_case_insensitively(name: str) -> None:
    transcript = build_transcript(
        _probe(
            headers={name: f"Bearer {SECOND_VALUE}"},
            request=HttpRequestSpec(
                method="GET",
                path="/invoices/2",
                headers={name.lower(): f"Bearer {SECOND_VALUE}"},
            ),
        ),
        redactor=_redactor(),
        phase="baseline",
    )
    assert transcript.headers[name] == REDACTED
    assert transcript.request.headers[name.lower()] == REDACTED
    _assert_no_secret(transcript.model_dump_json())


def test_a_captured_canary_in_a_credential_header_keeps_the_capture_marker() -> None:
    encoded = encoded_forms(CANARY)[-1]
    transcript = build_transcript(
        _probe(headers={"Set-Cookie": f"secret={encoded}"}),
        redactor=_redactor(),
        phase="exploit",
    )
    assert transcript.headers["Set-Cookie"] == CANARY_CAPTURED
    _assert_no_secret(transcript.model_dump_json())


def test_a_body_without_a_capture_is_cut_from_the_start_and_marked() -> None:
    body = "A" * (MAX_BODY_BYTES + 512)
    transcript = build_transcript(_probe(body=body), redactor=_redactor(), phase="baseline")
    assert len(transcript.body.encode("utf-8")) <= MAX_BODY_BYTES
    assert not transcript.body.startswith(BODY_CUT_MARKER)
    assert transcript.body.endswith(BODY_CUT_MARKER)
    assert "A" * (MAX_BODY_BYTES // 2) in transcript.body


def test_a_short_body_is_not_marked_as_cut() -> None:
    transcript = build_transcript(
        _probe(body="nothing to hide"),
        redactor=_redactor(),
        phase="baseline",
    )
    assert transcript.body == "nothing to hide"
    assert BODY_CUT_MARKER not in transcript.body


@pytest.mark.parametrize("form", encoded_forms(CANARY))
def test_a_capture_straddling_the_cut_boundary_never_leaks_fragments(form: str) -> None:
    # A cut at MAX_BODY_BYTES would split this value in two; redaction must
    # happen on the whole body before the window is chosen.
    body = "x" * (MAX_BODY_BYTES - 10) + form + "y" * (MAX_BODY_BYTES + 100)
    transcript = build_transcript(_probe(body=body), redactor=_redactor(), phase="exploit")
    assert CANARY_CAPTURED in transcript.body
    assert len(transcript.body.encode("utf-8")) <= MAX_BODY_BYTES
    assert BODY_CUT_MARKER in transcript.body
    _assert_no_secret(transcript.body)


def test_the_cut_centers_on_a_capture_late_in_a_large_body() -> None:
    body = "a" * 12_000 + CANARY + "b" * 12_000
    transcript = build_transcript(_probe(body=body), redactor=_redactor(), phase="exploit")
    assert transcript.body.count(BODY_CUT_MARKER) == 2
    assert CANARY_CAPTURED in transcript.body
    assert len(transcript.body.encode("utf-8")) <= MAX_BODY_BYTES
    _assert_no_secret(transcript.body)


def test_a_multibyte_cut_boundary_stays_valid_utf8() -> None:
    body = "é" * (MAX_BODY_BYTES // 2) + CANARY + "🍣" * (MAX_BODY_BYTES)
    transcript = build_transcript(_probe(body=body), redactor=_redactor(), phase="exploit")
    assert transcript.body.encode("utf-8").decode("utf-8") == transcript.body
    assert len(transcript.body.encode("utf-8")) <= MAX_BODY_BYTES
    assert CANARY_CAPTURED in transcript.body
    _assert_no_secret(transcript.body)


def test_the_cut_stays_within_4_kb_for_every_capture_position() -> None:
    for prefix in range(1900, 2200):
        body = "a" * prefix + CANARY + "b" * 6000
        transcript = build_transcript(_probe(body=body), redactor=_redactor(), phase="exploit")
        assert len(transcript.body.encode("utf-8")) <= MAX_BODY_BYTES
        assert BODY_CUT_MARKER in transcript.body
        assert CANARY_CAPTURED in transcript.body
        _assert_no_secret(transcript.body)


def test_a_canary_embedded_in_a_base64_blob_is_redacted() -> None:

    blob = base64.b64encode(json.dumps({"token": CANARY}).encode("utf-8")).decode("ascii")
    transcript = build_transcript(
        _probe(
            body=f'{{"data": "{blob}"}}',
            headers={"x-blob": blob},
            request=HttpRequestSpec(method="GET", path="/invoices/2", body={"payload": blob}),
        ),
        redactor=_redactor(),
        phase="exploit",
    )
    assert CANARY_CAPTURED in transcript.body
    assert transcript.headers["x-blob"] == CANARY_CAPTURED
    assert transcript.request.body == {"payload": CANARY_CAPTURED}
    _assert_no_secret(transcript.model_dump_json())


def test_a_canary_embedded_in_a_jwt_segment_is_redacted() -> None:

    payload = base64.urlsafe_b64encode(json.dumps({"sub": SECOND_CANARY}).encode()).decode()
    token = f"eyJhbGciOiJIUzI1NiJ9.{payload.rstrip('=')}.signaturepart"
    transcript = build_transcript(
        _probe(body=f"Bearer {token}", headers={"x-token": token}),
        redactor=_redactor(),
        phase="exploit",
    )
    assert CANARY_CAPTURED in transcript.body
    assert CANARY_CAPTURED in transcript.headers["x-token"]
    _assert_no_secret(transcript.model_dump_json())


def test_a_failed_probe_cannot_become_a_transcript() -> None:
    with pytest.raises(ValueError, match="HTTP status"):
        build_transcript(
            _probe(body=f"error echoing {CANARY}", status=0),
            redactor=_redactor(),
            phase="exploit",
        )


def test_a_redactor_built_from_a_canary_set_is_accepted() -> None:
    redactor = Redactor.from_canary_set(CanarySet(values={"tenant_b": CANARY}))
    transcript = build_transcript(
        _probe(body=f"leaked {CANARY}"),
        redactor=redactor,
        phase="exploit",
    )
    assert transcript.body == f"leaked {CANARY_CAPTURED}"
    assert json.dumps(transcript.model_dump(mode="json")).find(CANARY) == -1
