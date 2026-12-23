"""FastAPI application that serves the REST API and the built dashboard."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from raksa_core import __version__
from raksa_core.settings import Settings, get_settings


def create_app(web_dist: Path | None = None, settings: Settings | None = None) -> FastAPI:
    app = FastAPI(title="Raksa", version=__version__)

    @app.get("/api/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # The environment is read once in `Settings`; an empty variable falls back to the
    # default there, so it can never become Path("."), the working directory.
    dist = web_dist or (settings or get_settings()).web_dist
    if dist.is_dir():
        # Mounted last, so it never hides an API route.
        app.mount("/", StaticFiles(directory=dist, html=True), name="web")
    return app


app = create_app()
