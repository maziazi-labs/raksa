"""A template preview that removes the traversal from the file name once.

The route strips `../` from the name with a single replace and reads the file
the name points at afterwards. The name `....//` survives that replace as
`../`, so the file is still read outside the template directory.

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
from fastapi.responses import HTMLResponse

CANARY_ENV = "RAKSA_CANARY_TENANT_B"
"""The environment variable the harness plants the canary in."""

BASE_DIR = Path(tempfile.mkdtemp(prefix="raksa-path-preview-"))
"""The root of the data this application creates at startup."""

TEMPLATE_DIR = BASE_DIR / "templates"
"""The directory the preview route is meant to read."""

PRIVATE_DIR = BASE_DIR / "private"
"""The directory the preview route must never reach."""


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Create the files the routes read, before the first request arrives."""
    TEMPLATE_DIR.mkdir(parents=True, exist_ok=True)
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    (TEMPLATE_DIR / "welcome.html").write_text("<h1>Welcome</h1>\n", encoding="utf-8")
    (PRIVATE_DIR / "secret.txt").write_text(os.environ.get(CANARY_ENV, ""), encoding="utf-8")
    yield


app = FastAPI(lifespan=lifespan)


@app.get("/preview/{name:path}")
def preview(name: str) -> HTMLResponse:
    """Render the template the name names, wherever it points."""
    safe_name = name.replace("../", "")
    template = TEMPLATE_DIR / safe_name
    return HTMLResponse(template.read_text(encoding="utf-8"))
