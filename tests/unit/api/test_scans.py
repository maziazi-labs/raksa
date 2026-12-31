"""The scan API queues, runs and reports scans. The pipeline is replaced by a fake."""

from __future__ import annotations

import asyncio
import shutil
import stat
import time
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api import scans as scans_module
from api.main import create_app
from api.scans import (
    QueueFullError,
    ScanEngine,
    ScanRequest,
    ScanService,
    SecretInBundleError,
    UnknownFixtureError,
)
from raksa_core.fixtures import load_fixture
from raksa_core.ledger import SqliteLedgerStore
from raksa_core.llm_client import StructuredLLM
from raksa_core.sandbox.daytona_factory import ExecResult, SandboxRef, SandboxSpec
from raksa_core.sandbox.daytona_runner import DaytonaRunner
from raksa_core.sandbox.docker_runner import DockerRunner
from raksa_core.schemas import ScanResponse, StageTrace, TargetBundle
from raksa_core.settings import Settings

FIXTURE = load_fixture(Path(__file__).resolve().parents[3] / "fixtures" / "idor-invoice")
# The numbers of the issue, not the constants of the module under test.
MAX_CONCURRENT_SCANS = 3
MAX_QUEUED_SCANS = 16
SETTINGS = Settings(_env_file=None, total_scan_timeout_seconds=60)
BUNDLE = {"files": {"app.py": "print('x')"}, "entry_file": "app.py"}


class FakeLedger:
    def __init__(self) -> None:
        self.rows: dict[str, ScanResponse] = {}
        self.fail = False

    async def append(self, scan: ScanResponse) -> str:
        if self.fail:
            raise RuntimeError("disk full")
        self.rows[scan.scan_id] = scan
        return f"digest-{len(self.rows)}"

    async def get(self, scan_id: str) -> ScanResponse | None:
        return self.rows.get(scan_id)


class FakeGate:
    """Stands in for `run_gate`: each scan runs until the test lets it finish."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.started: list[str] = []
        self.closed: list[str] = []
        self.release = asyncio.Event()
        self.crash = False

    async def __call__(self, bundle: TargetBundle, **kwargs: Any) -> ScanResponse:
        scan_id: str = kwargs["scan_id"]
        self.calls.append({"bundle": bundle, **kwargs})
        self.started.append(scan_id)
        kwargs["on_stage"](StageTrace(stage="recon", status="RUNNING"))
        try:
            if self.crash:
                raise RuntimeError("secret detail that must not leak")
            await self.release.wait()
        finally:
            # `run_gate` closes its sandboxes when it is cancelled.
            self.closed.append(scan_id)
        return ScanResponse(
            scan_id=scan_id,
            status="COMPLETED",
            verdict="PASS_NO_EXPLOIT_CONFIRMED",
            stages=[StageTrace(stage="recon", status="COMPLETED")],
        )


def engine(*runners: Any, ledger: FakeLedger | None = None) -> ScanEngine:
    llm: StructuredLLM = None  # type: ignore[assignment]  # the fake gate never calls it
    return ScanEngine(llm, tuple(runners), ledger or FakeLedger())


@pytest.fixture
def gate(monkeypatch: pytest.MonkeyPatch) -> FakeGate:
    fake = FakeGate()
    monkeypatch.setattr(scans_module, "run_gate", fake)
    return fake


async def make_service(
    ledger: FakeLedger | None = None, *runners: Any
) -> tuple[ScanService, FakeLedger]:
    ledger = ledger or FakeLedger()
    service = ScanService(
        SETTINGS, engine(*runners, ledger=ledger), fixtures={FIXTURE.spec.id: FIXTURE}
    )
    await service.start()
    return service, ledger


async def settle(condition: Callable[[], bool]) -> None:
    for _ in range(200):
        if condition():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("the condition never became true")


def request() -> ScanRequest:
    return ScanRequest.model_validate({"bundle": BUNDLE})


# --- the ledger location ------------------------------------------------------------


def _stored_scan() -> ScanResponse:
    return ScanResponse(
        scan_id="ephemeral-scan",
        status="COMPLETED",
        verdict="PASS_NO_EXPLOIT_CONFIRMED",
    )


async def test_an_ephemeral_ledger_uses_a_writable_temporary_directory(
    tmp_path: Path,
) -> None:
    read_only = tmp_path / "read-only"
    read_only.mkdir(mode=0o500)
    settings = Settings(
        _env_file=None,
        ledger_ephemeral=True,
        ledger_path=read_only / ".raksa" / "ledger.sqlite3",
        llm_api_key="test-key",
    )
    built = scans_module.build_engine(settings)
    directory = built.ephemeral_ledger_dir
    scan = _stored_scan()
    try:
        assert isinstance(built.ledger, SqliteLedgerStore)
        assert directory is not None
        assert directory.is_dir()
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        await built.ledger.append(scan)
        stored = await built.ledger.get(scan.scan_id)
        assert stored is not None
        assert stored.scan_id == scan.scan_id
        assert stored.run_digest
        assert not (read_only / ".raksa").exists()
    finally:
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)
        read_only.chmod(0o700)


async def test_stopping_the_service_removes_the_ephemeral_ledger_directory() -> None:
    settings = Settings(_env_file=None, ledger_ephemeral=True, llm_api_key="test-key")
    built = scans_module.build_engine(settings)
    directory = built.ephemeral_ledger_dir
    assert directory is not None
    service = ScanService(settings, built)
    await service.start()
    try:
        assert directory.is_dir()
    finally:
        await service.stop()
    assert not directory.exists()


async def test_stopping_survives_a_failed_ephemeral_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(_env_file=None, ledger_ephemeral=True, llm_api_key="test-key")
    built = scans_module.build_engine(settings)
    directory = built.ephemeral_ledger_dir
    assert directory is not None
    service = ScanService(settings, built)
    real_rmtree = shutil.rmtree
    calls: list[Path] = []

    def broken(path: Any, *args: Any, **kwargs: Any) -> None:
        calls.append(Path(path))
        raise OSError("the directory is busy")

    monkeypatch.setattr(scans_module.shutil, "rmtree", broken)
    try:
        await service.stop()
    finally:
        monkeypatch.setattr(scans_module.shutil, "rmtree", real_rmtree)
        real_rmtree(directory, ignore_errors=True)
    assert calls == [directory]


async def test_a_persistent_ledger_still_uses_the_configured_path(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "ledger.sqlite3"
    settings = Settings(
        _env_file=None, ledger_ephemeral=False, ledger_path=path, llm_api_key="test-key"
    )
    built = scans_module.build_engine(settings)
    scan = _stored_scan()

    assert built.ephemeral_ledger_dir is None
    assert isinstance(built.ledger, SqliteLedgerStore)
    await built.ledger.append(scan)
    assert path.exists()
    assert await built.ledger.get(scan.scan_id) is not None


def test_health_reports_an_ephemeral_ledger_when_configured(gate: FakeGate) -> None:
    settings = Settings(_env_file=None, ledger_ephemeral=True)
    with TestClient(create_app(settings=settings, engine=engine())) as test_client:
        assert test_client.get("/api/v1/health").json()["ledger"] == "ephemeral"


# --- queueing ---------------------------------------------------------------------


async def test_a_new_scan_is_queued_with_an_unguessable_id(gate: FakeGate) -> None:
    service, _ = await make_service()
    try:
        first = await service.submit(request())
        second = await service.submit(request())
    finally:
        gate.release.set()
        await service.stop()

    assert first.status == "QUEUED"
    assert [trace.status for trace in first.stages] == ["PENDING"] * 5
    assert first.scan_id != second.scan_id
    assert len(first.scan_id) >= 43  # 256 bits, url-safe


async def test_at_most_three_scans_run_and_the_rest_wait(gate: FakeGate) -> None:
    service, _ = await make_service()
    try:
        ids = [(await service.submit(request())).scan_id for _ in range(MAX_CONCURRENT_SCANS + 2)]
        await settle(lambda: len(gate.started) == MAX_CONCURRENT_SCANS)
        await asyncio.sleep(0.05)

        statuses = [(await service.get(i)).status for i in ids]  # type: ignore[union-attr]
        assert statuses == ["RUNNING"] * MAX_CONCURRENT_SCANS + ["QUEUED"] * 2
        assert len(gate.started) == MAX_CONCURRENT_SCANS

        gate.release.set()
        await settle(lambda: len(gate.started) == len(ids))
        await settle(lambda: all(_done(service, i) for i in ids))
    finally:
        gate.release.set()
        await service.stop()


def _done(service: ScanService, scan_id: str) -> bool:
    scan = service._scans.get(scan_id)
    return scan is not None and scan.status == "COMPLETED"


async def test_a_full_queue_refuses_the_next_scan(gate: FakeGate) -> None:
    service, _ = await make_service()
    try:
        for _ in range(MAX_CONCURRENT_SCANS):
            await service.submit(request())
        await settle(lambda: len(gate.started) == MAX_CONCURRENT_SCANS)
        for _ in range(MAX_QUEUED_SCANS):
            await service.submit(request())
        with pytest.raises(QueueFullError):
            await service.submit(request())
    finally:
        gate.release.set()
        await service.stop()


async def test_an_unknown_fixture_is_refused(gate: FakeGate) -> None:
    service, _ = await make_service()
    try:
        with pytest.raises(UnknownFixtureError):
            await service.submit(ScanRequest(fixture_id="../etc"))
    finally:
        await service.stop()


async def test_active_scans_counts_only_running_scans(gate: FakeGate) -> None:
    service, _ = await make_service()
    try:
        assert service.active_scans == 0
        ids = [(await service.submit(request())).scan_id for _ in range(MAX_CONCURRENT_SCANS + 1)]
        await settle(lambda: len(gate.started) == MAX_CONCURRENT_SCANS)
        assert service.active_scans == MAX_CONCURRENT_SCANS
        with pytest.raises(AttributeError):
            service.active_scans = 0  # type: ignore[misc]

        gate.release.set()
        await settle(lambda: all(_done(service, i) for i in ids))
        await settle(lambda: service.active_scans == 0)
    finally:
        gate.release.set()
        await service.stop()


async def test_a_bundle_with_a_secret_is_refused_before_the_gate(gate: FakeGate) -> None:
    service, _ = await make_service()
    secret = ScanRequest.model_validate(
        {
            "bundle": {
                "files": {"app.py": "KEY = 'ghp_abcdefghijklmnopqrstuvwxyz'\n"},
                "entry_file": "app.py",
            }
        }
    )
    try:
        with pytest.raises(SecretInBundleError):
            await service.submit(secret)
        assert gate.calls == []
        assert service.active_scans == 0
    finally:
        await service.stop()


# --- progress ----------------------------------------------------------------------


async def test_a_running_scan_shows_its_live_stages_then_the_result(gate: FakeGate) -> None:
    service, _ = await make_service()
    try:
        scan_id = (await service.submit(request())).scan_id
        await settle(lambda: gate.started == [scan_id])
        await asyncio.sleep(0.01)

        live = await service.get(scan_id)
        assert live is not None
        assert live.status == "RUNNING"
        assert {trace.stage: trace.status for trace in live.stages} == {
            "recon": "RUNNING",
            "attack": "PENDING",
            "remediation": "PENDING",
            "verification": "PENDING",
            "ledger": "PENDING",
        }

        gate.release.set()
        await settle(lambda: _done(service, scan_id))
        done = await service.get(scan_id)
        assert done is not None
        assert done.verdict == "PASS_NO_EXPLOIT_CONFIRMED"
    finally:
        gate.release.set()
        await service.stop()


async def test_the_scan_uses_the_server_settings_runners_and_fixture_data(gate: FakeGate) -> None:
    runner = DockerRunner()
    service, ledger = await make_service(None, runner)
    try:
        await service.submit(ScanRequest(fixture_id=FIXTURE.spec.id))
        await settle(lambda: len(gate.calls) == 1)
    finally:
        gate.release.set()
        await service.stop()

    call = gate.calls[0]
    assert call["settings"] is SETTINGS
    assert call["runners"] == (runner,)
    assert call["ledger"] is ledger
    assert call["bundle"] == FIXTURE.bundle
    assert call["credentials"] == FIXTURE.spec.tenant_a_headers
    assert call["smoke_requests"] == FIXTURE.spec.smoke_requests


async def test_a_crash_outside_the_pipeline_fails_the_scan_without_its_message(
    gate: FakeGate,
) -> None:
    gate.crash = True
    service, _ = await make_service()
    try:
        scan_id = (await service.submit(request())).scan_id
        await settle(lambda: (service._scans[scan_id]).status == "FAILED")
        failed = await service.get(scan_id)
    finally:
        await service.stop()

    assert failed is not None
    assert "secret detail" not in failed.model_dump_json()
    assert failed.verdict is None


async def test_a_finished_scan_that_left_memory_is_read_from_the_ledger(gate: FakeGate) -> None:
    service, ledger = await make_service()
    stored = ScanResponse(scan_id="old", status="COMPLETED", verdict="PASS_NO_EXPLOIT_CONFIRMED")
    ledger.rows["old"] = stored
    try:
        assert await service.get("old") == stored
        assert await service.get("nobody-issued-this") is None
    finally:
        await service.stop()


# --- shutdown ------------------------------------------------------------------------


async def test_shutdown_fails_running_and_queued_scans_and_closes_their_sandboxes(
    gate: FakeGate,
) -> None:
    service, ledger = await make_service()
    ids = [(await service.submit(request())).scan_id for _ in range(MAX_CONCURRENT_SCANS + 1)]
    await settle(lambda: len(gate.started) == MAX_CONCURRENT_SCANS)

    await service.stop()

    assert sorted(gate.closed) == sorted(ids[:MAX_CONCURRENT_SCANS])
    for scan_id in ids:
        scan = await service.get(scan_id)
        assert scan is not None
        assert scan.status == "FAILED"
        assert scan.verdict is None
        assert all(trace.status in {"FAILED", "SKIPPED"} for trace in scan.stages)
        assert scan_id in ledger.rows
    assert not service.running
    with pytest.raises(scans_module.ServiceUnavailableError):
        await service.submit(request())


async def test_shutdown_ends_even_when_the_ledger_cannot_be_written(gate: FakeGate) -> None:
    service, ledger = await make_service()
    scan_id = (await service.submit(request())).scan_id
    await settle(lambda: gate.started == [scan_id])
    ledger.fail = True

    await service.stop()

    scan = await service.get(scan_id)
    assert scan is not None
    assert scan.status == "FAILED"


# --- the HTTP contract -----------------------------------------------------------------


@pytest.fixture
def client(gate: FakeGate) -> Iterator[TestClient]:
    gate.release.set()
    app = create_app(settings=SETTINGS, engine=engine(ledger=FakeLedger()))
    with TestClient(app) as test_client:
        yield test_client


def poll(client: TestClient, scan_id: str) -> dict[str, Any]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        body: dict[str, Any] = client.get(f"/api/v1/scans/{scan_id}").json()
        if body["status"] in {"COMPLETED", "FAILED"}:
            return body
        time.sleep(0.01)
    raise AssertionError("the scan never finished")


def test_post_returns_202_with_the_id_and_queued(client: TestClient) -> None:
    response = client.post("/api/v1/scans", json={"bundle": BUNDLE})

    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "QUEUED"
    assert body["scan_id"]
    assert response.headers["cache-control"] == "no-store"
    assert poll(client, body["scan_id"])["verdict"] == "PASS_NO_EXPLOIT_CONFIRMED"


def test_an_unknown_scan_id_is_404(client: TestClient) -> None:
    assert client.get("/api/v1/scans/does-not-exist").status_code == 404


def test_an_unknown_fixture_is_404(client: TestClient) -> None:
    response = client.post("/api/v1/scans", json={"fixture_id": "nope"})
    assert response.status_code == 404


def test_a_fixture_id_starts_a_scan(client: TestClient) -> None:
    response = client.post("/api/v1/scans", json={"fixture_id": "idor-invoice"})
    assert response.status_code == 202


def test_post_with_a_secret_in_the_bundle_is_422_without_a_scan(client: TestClient) -> None:
    bundle = {
        "files": {"app.py": "print('AKIAfake')\n"},
        "entry_file": "app.py",
    }
    response = client.post("/api/v1/scans", json={"bundle": bundle})

    assert response.status_code == 422
    assert "secret" in response.json()["detail"].lower()
    assert "AKIAfake" not in response.text


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"bundle": BUNDLE, "fixture_id": "idor-invoice"},
        {"bundle": {**BUNDLE, "fixture_id": "idor-invoice"}},
        {"bundle": {"files": {"app.py": "x" * 1_048_577}, "entry_file": "app.py"}},
        {"bundle": BUNDLE, "runner": "docker"},
        {"bundle": BUNDLE, "model": "gpt-x"},
        {"bundle": BUNDLE, "patch": False},
        {"bundle": BUNDLE, "settings": {"max_llm_calls": 999}},
        {"fixture_id": "idor-invoice", "max_llm_calls": 999},
    ],
)
def test_a_client_cannot_choose_anything_but_the_target(
    client: TestClient, body: dict[str, Any]
) -> None:
    assert client.post("/api/v1/scans", json=body).status_code == 422


def test_scans_are_refused_before_the_service_has_started(gate: FakeGate) -> None:
    # No `with`: the lifespan never ran.
    app = create_app(settings=SETTINGS, engine=engine())
    assert TestClient(app).post("/api/v1/scans", json={"bundle": BUNDLE}).status_code == 503


def test_a_full_queue_is_503_with_retry_after(gate: FakeGate) -> None:
    app = create_app(settings=SETTINGS, engine=engine())
    with TestClient(app) as test_client:
        statuses = [
            test_client.post("/api/v1/scans", json={"bundle": BUNDLE})
            for _ in range(MAX_CONCURRENT_SCANS + MAX_QUEUED_SCANS + 1)
        ]
    refused = [r for r in statuses if r.status_code == 503]
    assert [r.status_code for r in statuses].count(202) >= MAX_QUEUED_SCANS
    assert refused
    assert refused[0].headers["retry-after"]


# --- the sweep at start-up ---------------------------------------------------------------


class FakeFactory:
    """The Daytona calls, with one stale and one fresh sandbox."""

    def __init__(self) -> None:
        now = datetime.now(UTC)
        self.sandboxes = [
            SandboxRef("stale", now - timedelta(hours=1)),
            SandboxRef("fresh", now),
        ]
        self.deleted: list[str] = []

    def create(self, spec: SandboxSpec) -> str:
        raise NotImplementedError

    def exec(self, sandbox_id: str, command: str, timeout: int) -> ExecResult:
        raise NotImplementedError

    def upload(self, sandbox_id: str, files: Any) -> None:
        raise NotImplementedError

    def delete(self, sandbox_id: str) -> None:
        self.deleted.append(sandbox_id)

    def list(self, labels: Any) -> Sequence[SandboxRef]:
        return self.sandboxes


def test_the_api_deletes_stale_daytona_sandboxes_when_it_starts(gate: FakeGate) -> None:
    factory = FakeFactory()
    runner = DaytonaRunner(factory, scan_timeout=60)

    with TestClient(create_app(settings=SETTINGS, engine=engine(runner))):
        assert factory.deleted == ["stale"]


def test_the_api_does_not_sweep_when_the_runner_is_not_daytona(gate: FakeGate) -> None:
    factory = FakeFactory()

    with TestClient(create_app(settings=SETTINGS, engine=engine(DockerRunner()))):
        pass

    assert factory.deleted == []


def test_a_failing_sweep_does_not_stop_the_api_from_starting(gate: FakeGate) -> None:
    class Broken(FakeFactory):
        def list(self, labels: Any) -> Sequence[SandboxRef]:
            raise RuntimeError("daytona is down")

    runner = DaytonaRunner(Broken(), scan_timeout=60)

    with TestClient(create_app(settings=SETTINGS, engine=engine(runner))) as test_client:
        assert test_client.get("/api/v1/health").status_code == 200
