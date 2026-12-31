"""FastAPI application that serves the REST API and the built dashboard."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from api.docs import create_docs_router
from api.export import create_export_router
from api.fixtures import create_fixtures_router
from api.limits import (
    SECURITY_HEADERS,
    DemoLimitsMiddleware,
    LimitsConfig,
    ReplayScanService,
    SecurityHeadersMiddleware,
    without_docker_runner,
)
from api.scans import ScanEngine, ScanService, build_engine, router
from raksa_core import __version__
from raksa_core.logging import configure_logging, get_logger
from raksa_core.sandbox.labels import ISOLATION_LABELS
from raksa_core.settings import Settings, get_settings

LOGGER = get_logger("api.main")

# Install the redacting logging pipeline before the app or any logger emits.
configure_logging()


def create_app(
    web_dist: Path | None = None,
    settings: Settings | None = None,
    *,
    engine: ScanEngine | None = None,
    limits: LimitsConfig | None = None,
) -> FastAPI:
    """Build the API. `engine` replaces the model, runners and ledger, for tests.

    `limits` replaces the demo limits. Without it, the limits run exactly when
    the settings mark this process as the public demo (`RAKSA_PUBLIC_DEMO=true`).
    """
    resolved = settings or get_settings()
    limits_config = (
        limits
        if limits is not None
        else (
            LimitsConfig(trusted_proxies=resolved.trusted_proxies) if resolved.public_demo else None
        )
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        chosen = engine or build_engine(resolved)
        if resolved.public_demo:
            # The public demo never runs pasted code with Docker on the API host.
            chosen = without_docker_runner(chosen)
        service = (
            ReplayScanService(resolved, chosen)
            if limits_config is not None
            else ScanService(resolved, chosen)
        )
        await service.start()
        app.state.scans = service
        try:
            yield
        finally:
            await service.stop()

    app = FastAPI(title="Raksa", version=__version__, lifespan=lifespan)
    if limits_config is not None:
        app.add_middleware(DemoLimitsMiddleware, config=limits_config)
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(router)
    app.include_router(create_fixtures_router())
    app.include_router(create_export_router())
    app.include_router(create_docs_router())

    @app.get("/api/v1/health")
    async def health() -> dict[str, str | dict[str, str]]:
        return {
            "status": "ok",
            "version": __version__,
            "ledger": "ephemeral" if resolved.ledger_ephemeral else "persistent",
            "execution_modes": {str(mode): label for mode, label in ISOLATION_LABELS.items()},
        }

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, _error: Exception) -> JSONResponse:
        LOGGER.exception("unhandled error while serving %s", request.url.path)
        return JSONResponse(
            status_code=500,
            content={"detail": "internal server error"},
            headers=dict(SECURITY_HEADERS),
        )

    # The environment is read once in `Settings`; an empty variable falls back to the
    # default there, so it can never become Path("."), the working directory.
    dist = web_dist or resolved.web_dist
    if dist.is_dir():
        # Mounted last, so it never hides an API route.
        app.mount("/", StaticFiles(directory=dist, html=True), name="web")
    return app


app = create_app()
