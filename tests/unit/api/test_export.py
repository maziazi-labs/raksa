"""Tests for downloading the gate report from the REST API."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.export import create_export_router
from raksa_core.redaction import Redactor
from raksa_core.report import render_json, render_markdown
from raksa_core.schemas import ScanResponse, StageTrace

SCAN_ID = "a" * 43  # secrets.token_urlsafe(32) is 43 URL-safe characters.


class FakeScans:
    """Stands in for `ScanService`: one lookup and a running flag."""

    def __init__(self, scans: dict[str, ScanResponse] | None = None, *, running: bool = True):
        self.scans = scans or {}
        self.running = running

    async def get(self, scan_id: str) -> ScanResponse | None:
        return self.scans.get(scan_id)


def _scan(scan_id: str = SCAN_ID, status: str = "COMPLETED") -> ScanResponse:
    return ScanResponse(
        scan_id=scan_id,
        status=status,
        verdict="PASS_NO_EXPLOIT_CONFIRMED",
        stages=[StageTrace(stage="recon", status="COMPLETED")],
        run_digest="digest-1",
    )


def _client(scans: FakeScans) -> TestClient:
    app = FastAPI()
    app.state.scans = scans
    app.include_router(create_export_router())
    return TestClient(app)


def _url(scan_id: str = SCAN_ID, fmt: str | None = "md") -> str:
    query = "" if fmt is None else f"?format={fmt}"
    return f"/api/v1/scans/{scan_id}/export{query}"


def test_markdown_export_matches_the_cli_report() -> None:
    scan = _scan()
    client = _client(FakeScans({SCAN_ID: scan}))

    response = client.get(_url(fmt="md"))

    assert response.status_code == 200
    assert response.headers["content-disposition"] == f'attachment; filename="raksa-{SCAN_ID}.md"'
    assert response.headers["content-type"].startswith("text/markdown")
    assert response.headers["cache-control"] == "no-store"
    assert response.text == render_markdown(scan, redactor=Redactor())


def test_json_export_matches_the_cli_report() -> None:
    scan = _scan()
    client = _client(FakeScans({SCAN_ID: scan}))

    response = client.get(_url(fmt="json"))

    assert response.status_code == 200
    assert response.headers["content-disposition"] == f'attachment; filename="raksa-{SCAN_ID}.json"'
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["cache-control"] == "no-store"
    assert response.text == render_json(scan, redactor=Redactor())


def test_running_and_queued_scans_return_409() -> None:
    for status in ("QUEUED", "RUNNING"):
        client = _client(FakeScans({SCAN_ID: _scan(status=status)}))

        response = client.get(_url(fmt="md"))

        assert response.status_code == 409
        assert "content-disposition" not in response.headers


def test_unknown_format_or_missing_format_returns_422() -> None:
    client = _client(FakeScans({SCAN_ID: _scan()}))

    for fmt in ("pdf", "MD", "", None):
        response = client.get(_url(fmt=fmt))
        assert response.status_code == 422
        assert "content-disposition" not in response.headers


def test_unknown_scan_returns_404() -> None:
    client = _client(FakeScans({SCAN_ID: _scan()}))

    response = client.get(_url("b" * 43, "md"))

    assert response.status_code == 404


def test_service_that_is_not_running_returns_503() -> None:
    client = _client(FakeScans({SCAN_ID: _scan()}, running=False))

    response = client.get(_url(fmt="md"))

    assert response.status_code == 503


def test_hostile_scan_id_is_not_put_in_the_filename() -> None:
    hostile = 'x"; X-Injected: 1'
    scans = FakeScans({hostile: _scan(hostile)})
    client = _client(scans)

    response = client.get(_url(hostile, "md"))

    assert response.status_code == 404
    assert "content-disposition" not in response.headers
    assert "X-Injected" not in response.headers


def test_export_never_returns_a_header_injection_from_a_stored_scan_id() -> None:
    hostile = "../evil"
    scans: dict[str, Any] = {hostile: _scan(hostile)}
    client = _client(FakeScans(scans))

    response = client.get(f"/api/v1/scans/{hostile.replace('/', '%2F')}/export?format=md")

    assert response.status_code == 404
    assert "content-disposition" not in response.headers
