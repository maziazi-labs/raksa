"""Start scans and report their progress.

The dashboard posts a target, gets a `scan_id` back at once and polls the scan
about once per second. The pipeline itself is `raksa_core.orchestrator.run_gate`.

* A scan waits in a bounded queue. A dispatcher starts it as soon as one of
  `MAX_CONCURRENT_SCANS` slots is free. A full queue is an honest 503, never a
  scan that is silently dropped.
* The server decides everything but the target: the runner, the model and every
  limit come from `Settings`. The request model forbids any other field.
* A `scan_id` is 256 bits of randomness, because there is no login. An id that
  nobody issued is 404.
* On shutdown every scan that has not finished becomes `FAILED`, its sandboxes
  are closed first, and the failure is written to the ledger.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import secrets
import shutil
import tempfile
import uuid
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Annotated, Final, Self

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import model_validator

from raksa_core.fixtures import Fixture, FixtureError, list_fixtures
from raksa_core.ledger import LedgerStore, SqliteLedgerStore
from raksa_core.llm_client import OpenAICompatibleLLM, StructuredLLM
from raksa_core.loader import DEFAULT_MAX_TOTAL_BYTES
from raksa_core.logging import get_logger
from raksa_core.orchestrator import STAGES, run_gate
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import SandboxRunner
from raksa_core.sandbox.daytona_factory import DaytonaV0Factory
from raksa_core.sandbox.daytona_runner import DaytonaRunner
from raksa_core.sandbox.docker_runner import DockerRunner
from raksa_core.sandbox.selection import DAYTONA_MODE, select_runner
from raksa_core.schemas import (
    Contract,
    HttpRequestSpec,
    ScanResponse,
    StageTrace,
    TargetBundle,
)
from raksa_core.settings import Settings

__all__ = [
    "MAX_CONCURRENT_SCANS",
    "MAX_QUEUED_SCANS",
    "SECRET_PREFIXES",
    "QueueFullError",
    "ScanEngine",
    "ScanRequest",
    "ScanService",
    "SecretInBundleError",
    "UnknownFixtureError",
    "build_engine",
    "contains_secret_material",
    "router",
]

LOGGER = get_logger("api.scans")

MAX_CONCURRENT_SCANS: Final = 3
"""Scans that run at the same time."""

MAX_QUEUED_SCANS: Final = 16
"""Scans that wait for a free slot. The next one is refused."""

SECRET_PREFIXES: Final = (
    "-----BEGIN PRIVATE KEY",
    "github_pat_",
    "ghp_",
    "xoxb-",
    "AIza",
    "AKIA",
    "sk-",
)
"""High-confidence credential prefixes that pasted code must never carry."""

_SECRET_PATTERN: Final = re.compile(
    "|".join(
        re.escape(prefix) if prefix.startswith("-----") else rf"\b{re.escape(prefix)}"
        for prefix in SECRET_PREFIXES
    )
)

MAX_RETAINED_SCANS: Final = 256
"""Finished scans kept in memory. An older one is read from the ledger."""

SHUTDOWN_GRACE_SECONDS: Final = 10.0
"""How long shutdown waits for cancelled scans to close their sandboxes."""

SWEEP_TIMEOUT_SECONDS: Final = 20.0
"""How long start-up waits for the sweep of stale sandboxes."""

LEDGER_WRITE_SECONDS: Final = 5.0
"""How long shutdown waits for the ledger to take one failed scan."""

SHUTDOWN_DETAIL: Final = "the API shut down before the scan finished"

_ACTIVE: Final = frozenset({"QUEUED", "RUNNING"})


class QueueFullError(Exception):
    """Every slot is busy and the queue is full."""


class UnknownFixtureError(Exception):
    """The request names a fixture that does not exist."""


class SecretInBundleError(Exception):
    """The pasted code contains a credential-shaped secret."""


class ServiceUnavailableError(Exception):
    """The service is not running: it never started or it is shutting down."""


def contains_secret_material(text: str) -> bool:
    """Best-effort: whether `text` carries a high-confidence secret prefix."""
    return _SECRET_PATTERN.search(text) is not None


class ScanRequest(Contract):
    """What a client may send: a target, and nothing that configures the scan."""

    bundle: TargetBundle | None = None
    fixture_id: str | None = None

    @model_validator(mode="after")
    def _exactly_one_target(self) -> Self:
        if (self.bundle is None) == (self.fixture_id is None):
            raise ValueError("send either bundle or fixture_id, not both and not neither")
        if self.bundle is not None:
            if self.bundle.fixture_id is not None:
                raise ValueError("bundle.fixture_id is set by the server; send fixture_id instead")
            size = sum(len(text.encode()) for text in self.bundle.files.values())
            if size > DEFAULT_MAX_TOTAL_BYTES:
                raise ValueError(f"the bundle is larger than {DEFAULT_MAX_TOTAL_BYTES} bytes")
        return self


@dataclass(frozen=True, slots=True)
class ScanEngine:
    """The collaborators of a scan. Built from the settings, never from a request."""

    llm: StructuredLLM
    runners: tuple[SandboxRunner, ...]
    ledger: LedgerStore
    ephemeral_ledger_dir: Path | None = None
    """The temporary directory of an ephemeral ledger, removed on shutdown."""


def build_engine(settings: Settings) -> ScanEngine:
    """Build the model client, the ranked runners and the ledger of this process.

    The Docker daemon is not asked here: `DockerRunner` raises
    `SandboxUnavailableError` when it does not answer, and the scan then goes to
    the next runner or ends as `SANDBOX_UNAVAILABLE`.

    An ephemeral run writes its ledger in a fresh temporary directory (mode
    `0700`) instead of `settings.ledger_path`, so a read-only working directory
    never stops it.
    """
    selection = select_runner(settings, lambda: shutil.which("docker") is not None)
    runners: list[SandboxRunner] = []
    for mode in selection.candidates:
        if mode == DAYTONA_MODE:
            runners.append(
                DaytonaRunner(
                    DaytonaV0Factory(settings), scan_timeout=settings.total_scan_timeout_seconds
                )
            )
        else:
            runners.append(DockerRunner())
    ephemeral_dir: Path | None = None
    ledger_path = settings.ledger_path
    if settings.ledger_ephemeral:
        ephemeral_dir = Path(tempfile.mkdtemp(prefix="raksa-ledger-"))
        ledger_path = ephemeral_dir / "ledger.sqlite3"
    # The scan redacts its own response before it reaches the ledger.
    ledger = SqliteLedgerStore(ledger_path, redactor=Redactor())
    return ScanEngine(OpenAICompatibleLLM(settings), tuple(runners), ledger, ephemeral_dir)


@dataclass(frozen=True, slots=True)
class _Job:
    scan_id: str
    bundle: TargetBundle
    fixture: Fixture | None


class ScanService:
    """Queue, run and remember the scans of one API process."""

    def __init__(
        self,
        settings: Settings,
        engine: ScanEngine,
        *,
        fixtures: Mapping[str, Fixture] | None = None,
    ) -> None:
        self._settings = settings
        self._engine = engine
        self._fixtures = dict(fixtures) if fixtures is not None else None
        self._scans: OrderedDict[str, ScanResponse] = OrderedDict()
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._queue: asyncio.Queue[_Job] = asyncio.Queue(maxsize=MAX_QUEUED_SCANS)
        self._slots = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
        self._dispatcher: asyncio.Task[None] | None = None
        self._running = False

    # --- life cycle -----------------------------------------------------------

    @property
    def running(self) -> bool:
        """Whether the service accepts scans."""
        return self._running

    @property
    def active_scans(self) -> int:
        """The number of scans holding a concurrency slot right now."""
        return sum(1 for task in self._tasks.values() if not task.done())

    async def start(self) -> None:
        """Sweep stale sandboxes, load the fixtures and begin to dispatch scans."""
        for runner in self._engine.runners:
            if isinstance(runner, DaytonaRunner):
                await self._sweep(runner)
        if self._fixtures is None:
            self._fixtures = await asyncio.to_thread(_load_fixtures)
        self._running = True
        self._dispatcher = asyncio.create_task(self._dispatch(), name="raksa-scan-dispatcher")

    async def stop(self) -> None:
        """Fail every scan that has not finished, after its sandboxes are closed."""
        self._running = False
        if self._dispatcher is not None:
            self._dispatcher.cancel()
            await asyncio.gather(self._dispatcher, return_exceptions=True)
            self._dispatcher = None
        while not self._queue.empty():
            self._queue.get_nowait()
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            # Cancelling a scan makes `run_gate` close its sandboxes before it ends.
            _, pending = await asyncio.wait(tasks, timeout=SHUTDOWN_GRACE_SECONDS)
            if pending:
                LOGGER.warning("%d scan(s) did not stop within the grace period", len(pending))
        for scan_id, scan in list(self._scans.items()):
            if scan.status in _ACTIVE:
                await self._fail_on_shutdown(scan_id, scan)
        self._remove_ephemeral_ledger()

    def _remove_ephemeral_ledger(self) -> None:
        """Delete the temporary ledger directory, best effort: shutdown must end."""
        directory = self._engine.ephemeral_ledger_dir
        if directory is None or not directory.exists():
            return
        try:
            shutil.rmtree(directory)
        except OSError:
            LOGGER.warning("the ephemeral ledger directory could not be removed", exc_info=True)

    async def _sweep(self, runner: DaytonaRunner) -> None:
        """Delete the sandboxes a dead process left behind. It never stops start-up."""
        try:
            async with asyncio.timeout(SWEEP_TIMEOUT_SECONDS):
                deleted = await runner.delete_stale()
        except TimeoutError:
            LOGGER.warning("the sweep of stale sandboxes timed out")
            return
        if deleted:
            LOGGER.info("deleted %d stale sandbox(es)", deleted)

    # --- the requests ----------------------------------------------------------

    async def submit(self, request: ScanRequest) -> ScanResponse:
        """Queue a scan and return it as `QUEUED`."""
        if not self._running:
            raise ServiceUnavailableError
        fixture: Fixture | None = None
        if request.fixture_id is not None:
            fixture = (self._fixtures or {}).get(request.fixture_id)
            if fixture is None:
                raise UnknownFixtureError
        bundle = fixture.bundle if fixture is not None else request.bundle
        if bundle is None:
            # `ScanRequest` makes this impossible; fail loudly if that ever changes.
            raise ValueError("the request names no target")
        if request.bundle is not None and any(
            contains_secret_material(text) for text in request.bundle.files.values()
        ):
            raise SecretInBundleError
        scan_id = secrets.token_urlsafe(32)
        queued = ScanResponse(
            scan_id=scan_id,
            status="QUEUED",
            stages=[StageTrace(stage=stage, status="PENDING") for stage in STAGES],
        )
        try:
            self._queue.put_nowait(_Job(scan_id, bundle, fixture))
        except asyncio.QueueFull:
            raise QueueFullError from None
        self._remember(queued)
        return queued

    async def get(self, scan_id: str) -> ScanResponse | None:
        """The current state of a scan, or `None` when nobody issued this id."""
        scan = self._scans.get(scan_id)
        if scan is not None:
            return scan
        return await self._engine.ledger.get(scan_id)

    # --- the work ----------------------------------------------------------------

    async def _dispatch(self) -> None:
        """Start queued scans, at most `MAX_CONCURRENT_SCANS` at a time."""
        while True:
            await self._slots.acquire()
            try:
                job = await self._queue.get()
            except BaseException:
                self._slots.release()
                raise
            task = asyncio.create_task(self._run(job), name=f"raksa-scan-{job.scan_id[:8]}")
            self._tasks[job.scan_id] = task
            task.add_done_callback(partial(self._release, job.scan_id))

    def _release(self, scan_id: str, _task: asyncio.Task[None]) -> None:
        self._tasks.pop(scan_id, None)
        self._slots.release()

    async def _run(self, job: _Job) -> None:
        self._update(job.scan_id, status="RUNNING")
        fixture = job.fixture
        try:
            response = await run_gate(
                job.bundle,
                llm=self._engine.llm,
                runners=self._engine.runners,
                ledger=self._engine.ledger,
                settings=self._settings,
                on_stage=partial(self._on_stage, job.scan_id),
                scan_id=job.scan_id,
                credentials=fixture.spec.tenant_a_headers if fixture else None,
                smoke_requests=_smoke_requests(fixture),
            )
        except Exception:
            error_id = uuid.uuid4().hex[:12]
            LOGGER.exception("the scan failed outside the pipeline (id=%s)", error_id)
            response = self._failed(
                f"an unexpected error (id {error_id})", self._scans[job.scan_id]
            )
        self._remember(response)

    def _on_stage(self, scan_id: str, trace: StageTrace) -> None:
        """Show a stage on the live scan as soon as the pipeline reports it."""
        scan = self._scans.get(scan_id)
        if scan is None or scan.status != "RUNNING":
            return
        stages = [trace if known.stage == trace.stage else known for known in scan.stages]
        self._scans[scan_id] = scan.model_copy(update={"stages": stages})

    def _update(self, scan_id: str, *, status: str) -> None:
        scan = self._scans[scan_id]
        self._scans[scan_id] = scan.model_copy(update={"status": status})

    # --- bookkeeping ---------------------------------------------------------------

    def _remember(self, scan: ScanResponse) -> None:
        self._scans[scan.scan_id] = scan
        self._scans.move_to_end(scan.scan_id)
        excess = len(self._scans) - MAX_RETAINED_SCANS
        for scan_id in [i for i, kept in self._scans.items() if kept.status not in _ACTIVE]:
            if excess <= 0:
                break
            del self._scans[scan_id]
            excess -= 1

    @staticmethod
    def _failed(detail: str, live: ScanResponse) -> ScanResponse:
        """The live scan as a failed one: what ran is `FAILED`, what never ran is `SKIPPED`."""
        stages = [
            trace.model_copy(update={"status": "FAILED", "detail": detail})
            if trace.status == "RUNNING"
            else trace.model_copy(update={"status": "SKIPPED", "detail": detail})
            if trace.status == "PENDING"
            else trace
            for trace in live.stages
        ]
        return live.model_copy(
            update={"status": "FAILED", "stages": stages, "review_reason": detail}
        )

    async def _fail_on_shutdown(self, scan_id: str, live: ScanResponse) -> None:
        failed = self._failed(SHUTDOWN_DETAIL, live)
        self._scans[scan_id] = failed
        # A scan that never finished has no ledger row yet. The record is best
        # effort: shutdown must end even when the ledger cannot be written.
        with contextlib.suppress(Exception):
            async with asyncio.timeout(LEDGER_WRITE_SECONDS):
                digest = await self._engine.ledger.append(failed)
            self._scans[scan_id] = failed.model_copy(update={"run_digest": digest})


def _smoke_requests(fixture: Fixture | None) -> list[HttpRequestSpec]:
    return list(fixture.spec.smoke_requests) if fixture else []


def _load_fixtures() -> dict[str, Fixture]:
    try:
        return {fixture.spec.id: fixture for fixture in list_fixtures()}
    except FixtureError:
        LOGGER.exception("the fixtures could not be loaded; fixture scans are unavailable")
        return {}


# --- the routes ------------------------------------------------------------------

router = APIRouter(prefix="/api/v1")


def _service(request: Request) -> ScanService:
    service: ScanService | None = getattr(request.app.state, "scans", None)
    if service is None or not service.running:
        raise HTTPException(status_code=503, detail="the scan service is not running")
    return service


Scans = Annotated[ScanService, Depends(_service)]


@router.post("/scans", status_code=202, response_model=ScanResponse)
async def start_scan(body: ScanRequest, scans: Scans, response: Response) -> ScanResponse:
    response.headers["Cache-Control"] = "no-store"
    try:
        return await scans.submit(body)
    except UnknownFixtureError:
        raise HTTPException(status_code=404, detail="unknown fixture") from None
    except SecretInBundleError:
        raise HTTPException(
            status_code=422,
            detail="the pasted code contains a credential-shaped secret; remove it before scanning",
        ) from None
    except ServiceUnavailableError:
        raise HTTPException(status_code=503, detail="the scan service is not running") from None
    except QueueFullError:
        raise HTTPException(
            status_code=503,
            detail="too many scans are waiting",
            headers={"Retry-After": "5", "Cache-Control": "no-store"},
        ) from None


@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def read_scan(scan_id: str, scans: Scans, response: Response) -> ScanResponse:
    response.headers["Cache-Control"] = "no-store"
    scan = await scans.get(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="unknown scan")
    return scan
