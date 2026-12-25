"""FastAPI application that serves the REST API and the built dashboard."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from api.scans import ScanEngine, ScanService, build_engine, router
from raksa_core import __version__
from raksa_core.settings import Settings, get_settings


def create_app(
    web_dist: Path | None = None,
    settings: Settings | None = None,
    *,
    engine: ScanEngine | None = None,
) -> FastAPI:
    """Build the API. `engine` replaces the model, runners and ledger, for tests."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        resolved = settings or get_settings()
        service = ScanService(resolved, engine or build_engine(resolved))
        await service.start()
        app.state.scans = service
        try:
            yield
        finally:
            await service.stop()

    app = FastAPI(title="Raksa", version=__version__, lifespan=lifespan)
    app.include_router(router)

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
