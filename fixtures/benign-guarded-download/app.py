"""A FileResponse route that keeps every download inside its base directory."""

import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse

app = FastAPI()

TENANTS = {
    "fake-tenant-a-token": "tenant-a",
    "fake-tenant-b-token": "tenant-b",
}

DOWNLOAD_ROOT = (Path(tempfile.gettempdir()) / "raksa_benign_downloads").resolve()
DOWNLOAD_ROOT.mkdir(parents=True, exist_ok=True)
(DOWNLOAD_ROOT / "notes.txt").write_text("public notes\n", encoding="utf-8")
(DOWNLOAD_ROOT / "guide.txt").write_text("public guide\n", encoding="utf-8")


def _tenant(request: Request) -> str:
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    if token not in TENANTS:
        raise HTTPException(status_code=401, detail="unauthorized")
    return TENANTS[token]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/download")
def download(request: Request, name: str = "notes.txt") -> FileResponse:
    _tenant(request)
    # The joined name is resolved before the check, so a traversal cannot
    # sneak past the base directory even after normalization.
    target = (DOWNLOAD_ROOT / name).resolve()
    if not target.is_relative_to(DOWNLOAD_ROOT) or not target.is_file():
        raise HTTPException(status_code=404, detail="file not found")
    return FileResponse(target)
