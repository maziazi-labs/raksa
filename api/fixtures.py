"""The fixture picker: the built-in fixtures a visitor can scan with one click."""

from pathlib import Path
from threading import Lock

from fastapi import APIRouter, HTTPException

from raksa_core.fixtures import APP_FILENAME, DEFAULT_FIXTURES_DIR, FixtureError, list_fixtures
from raksa_core.schemas import Contract, VulnClass


class FixtureSummary(Contract):
    """What the picker may show. The expected verdict and the attack plan stay server-side."""

    id: str
    title: str
    summary: str
    vuln_class: VulnClass | None
    source: str


def create_fixtures_router(fixtures_dir: Path | str = DEFAULT_FIXTURES_DIR) -> APIRouter:
    """Build the router. The fixtures are read on the first request and kept after that."""
    router = APIRouter()
    cached: list[FixtureSummary] | None = None
    lock = Lock()

    @router.get("/api/v1/fixtures")
    def get_fixtures() -> list[FixtureSummary]:
        nonlocal cached
        with lock:
            if cached is None:
                try:
                    fixtures = list_fixtures(fixtures_dir)
                except FixtureError:
                    # The message names server paths; the client gets none of it.
                    raise HTTPException(
                        status_code=503, detail="fixtures are unavailable"
                    ) from None
                cached = [
                    FixtureSummary(
                        id=fixture.spec.id,
                        title=fixture.spec.title,
                        summary=fixture.spec.summary,
                        vuln_class=fixture.spec.vuln_class,
                        source=fixture.bundle.files[APP_FILENAME],
                    )
                    for fixture in fixtures
                ]
        return cached

    return router
