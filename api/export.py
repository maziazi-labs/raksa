"""Download a finished scan's gate report as a Markdown or JSON attachment."""

from __future__ import annotations

import re
from typing import Annotated, Final, Literal

from fastapi import APIRouter, HTTPException, Query, Response

from api.scans import Scans
from raksa_core.redaction import Redactor
from raksa_core.report import render_json, render_markdown

_SAFE_ID: Final = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_ACTIVE: Final = frozenset({"QUEUED", "RUNNING"})
_MEDIA_TYPE: Final = {"md": "text/markdown; charset=utf-8", "json": "application/json"}


def create_export_router() -> APIRouter:
    """Build the export route. The scan service and its contract come from `api.scans`."""
    router = APIRouter(prefix="/api/v1")

    @router.get("/scans/{scan_id}/export")
    async def export_scan(
        scan_id: str,
        scans: Scans,
        report_format: Annotated[Literal["md", "json"], Query(alias="format")],
    ) -> Response:
        # The id goes into a header, so reject anything that is not a plain token.
        if _SAFE_ID.fullmatch(scan_id) is None:
            raise HTTPException(status_code=404, detail="unknown scan")
        scan = await scans.get(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="unknown scan")
        if scan.status in _ACTIVE:
            raise HTTPException(status_code=409, detail="the scan is still running")

        redactor = Redactor()
        text = (
            render_markdown(scan, redactor=redactor)
            if report_format == "md"
            else render_json(scan, redactor=redactor)
        )
        return Response(
            content=text,
            media_type=_MEDIA_TYPE[report_format],
            headers={
                "Content-Disposition": (f'attachment; filename="raksa-{scan_id}.{report_format}"'),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    return router
