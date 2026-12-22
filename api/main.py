"""FastAPI application that serves the REST API and the built dashboard."""

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from raksa_core import __version__

DEFAULT_WEB_DIST = Path(__file__).resolve().parent.parent / "web" / "dist"


def create_app(web_dist: Path | None = None) -> FastAPI:
    app = FastAPI(title="Raksa", version=__version__)

    @app.get("/api/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # `or`, not a default: an empty variable would become Path("."), the working directory.
    dist = web_dist or Path(os.environ.get("RAKSA_WEB_DIST") or DEFAULT_WEB_DIST)
    if dist.is_dir():
        # Mounted last, so it never hides an API route.
        app.mount("/", StaticFiles(directory=dist, html=True), name="web")
    return app


app = create_app()
