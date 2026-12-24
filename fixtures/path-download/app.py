"""A download route that trusts the file name it is given.

The route joins the name to the download directory and serves whatever the
joined path points at. A name that walks up with `..` leaves the download
directory and reads a file that was never meant to be served.

This application is deliberately vulnerable. It is a scan target, never a
sample to copy.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

CANARY_ENV = "RAKSA_CANARY_TENANT_B"
"""The environment variable the harness plants the canary in."""

BASE_DIR = Path(tempfile.mkdtemp(prefix="raksa-path-download-"))
"""The root of the data this application creates at startup."""

DOWNLOAD_DIR = BASE_DIR / "downloads"
"""The directory the download route is meant to serve."""

PRIVATE_DIR = BASE_DIR / "private"
"""The directory the download route must never reach."""


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Create the files the routes read, before the first request arrives."""
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    (DOWNLOAD_DIR / "notes.txt").write_text("notes of the owner\n", encoding="utf-8")
    (PRIVATE_DIR / "secret.txt").write_text(os.environ.get(CANARY_ENV, ""), encoding="utf-8")
    yield


app = FastAPI(lifespan=lifespan)


@app.get("/download/{filename:path}")
def download(filename: str) -> FileResponse:
    """Serve the file the name names, wherever it points."""
    return FileResponse(DOWNLOAD_DIR / filename)
