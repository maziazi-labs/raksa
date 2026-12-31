"""The public demo limits: body size, per-IP hourly limits and the daily budget."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api import scans as scans_module
from api.limits import (
    CUSTOM_SCANS_PER_HOUR,
    FIXTURE_SCANS_PER_HOUR,
    MAX_REQUEST_BODY_BYTES,
    REJECTED_SCANS_PER_HOUR,
    REPLAY_NOTE,
    SECURITY_HEADERS,
    LimitsConfig,
    ReplayScanService,
    without_docker_runner,
)
from api.main import create_app
from api.scans import ScanEngine, ScanRequest
from raksa_core.fixtures import load_fixture
from raksa_core.llm_client import StructuredLLM
from raksa_core.sandbox.docker_runner import DockerRunner
from raksa_core.schemas import DualOracleResult, ScanResponse, StageTrace, Verdict
from raksa_core.settings import Settings

FIXTURE = load_fixture(Path(__file__).resolve().parents[3] / "fixtures" / "idor-invoice")
BUNDLE = {"files": {"app.py": "print('x')"}, "entry_file": "app.py"}
DEMO_SETTINGS = Settings(_env_file=None, public_demo=True, total_scan_timeout_seconds=60)


class FakeLedger:
    def __init__(self) -> None:
        self.rows: dict[str, ScanResponse] = {}

    async def append(self, scan: ScanResponse) -> str:
        self.rows[scan.scan_id] = scan
        return f"digest-{len(self.rows)}"

    async def get(self, scan_id: str) -> ScanResponse | None:
        return self.rows.get(scan_id)


class FakeGate:
    """Stands in for `run_gate`: every scan completes immediately."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, bundle: Any, **kwargs: Any) -> ScanResponse:
        self.calls.append({"bundle": bundle, **kwargs})
        return ScanResponse(
            scan_id=kwargs["scan_id"],
            status="COMPLETED",
            verdict="PASS_NO_EXPLOIT_CONFIRMED",
            stages=[StageTrace(stage="recon", status="COMPLETED")],
        )


@pytest.fixture
def gate(monkeypatch: pytest.MonkeyPatch) -> FakeGate:
    fake = FakeGate()
    monkeypatch.setattr(scans_module, "run_gate", fake)
    return fake


def make_engine(*runners: Any) -> ScanEngine:
    llm: StructuredLLM = None  # type: ignore[assignment]  # the fake gate never calls it
    return ScanEngine(llm, tuple(runners), FakeLedger())


def make_app(*runners: Any, limits: LimitsConfig | None = None) -> Any:
    return create_app(
        settings=DEMO_SETTINGS,
        engine=make_engine(*runners),
        limits=limits,
    )


def poll(client: TestClient, scan_id: str) -> dict[str, Any]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        body: dict[str, Any] = client.get(f"/api/v1/scans/{scan_id}").json()
        if body["status"] in {"COMPLETED", "FAILED"}:
            return body
        time.sleep(0.01)
    raise AssertionError("the scan never finished")


# --- body size ---------------------------------------------------------------------


def test_a_chunked_body_over_32_kb_is_refused_while_reading(gate: FakeGate) -> None:
    app = make_app()
    with TestClient(app) as client:

        def chunks() -> Any:
            yield b"{" + b" " * 4095
            for _ in range(MAX_REQUEST_BODY_BYTES // 4096):
                yield b" " * 4096
            yield b"}"

        response = client.post("/api/v1/scans", content=chunks())

    assert response.status_code == 413
    assert "larger than" in response.json()["detail"]
    assert gate.calls == []
    assert "content-security-policy" in response.headers


def test_a_body_of_exactly_32_kb_still_reaches_the_api(gate: FakeGate) -> None:
    prefix = '{"bundle":{"files":{"app.py":"'
    suffix = '"},"entry_file":"app.py"}}'
    padding = MAX_REQUEST_BODY_BYTES - len(prefix) - len(suffix)
    body = (prefix + "x" * padding + suffix).encode()
    assert len(body) == MAX_REQUEST_BODY_BYTES

    app = make_app()
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/scans",
            content=body,
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 202
    assert len(gate.calls) == 1


# --- per-IP hourly limits --------------------------------------------------------------


def test_a_forged_forwarded_for_does_not_evade_the_custom_limit(gate: FakeGate) -> None:
    app = make_app()
    with TestClient(app, client=("198.51.100.20", 40000)) as client:
        allowed = [
            client.post(
                "/api/v1/scans",
                json={"bundle": BUNDLE},
                headers={"X-Forwarded-For": f"203.0.113.{index}"},
            )
            for index in range(CUSTOM_SCANS_PER_HOUR)
        ]
        refused = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "203.0.113.99"},
        )

    assert [response.status_code for response in allowed] == [202] * CUSTOM_SCANS_PER_HOUR
    assert refused.status_code == 429
    assert int(refused.headers["retry-after"]) >= 1


def test_a_forged_header_from_an_rfc1918_peer_stays_in_the_bucket_of_the_peer(
    gate: FakeGate,
) -> None:
    app = make_app()
    with TestClient(app, client=("10.1.2.3", 40000)) as client:
        allowed = [
            client.post(
                "/api/v1/scans",
                json={"bundle": BUNDLE},
                headers={"X-Forwarded-For": f"203.0.113.{index}"},
            )
            for index in range(CUSTOM_SCANS_PER_HOUR)
        ]
        refused = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "203.0.113.200"},
        )

    assert [response.status_code for response in allowed] == [202] * CUSTOM_SCANS_PER_HOUR
    assert refused.status_code == 429


def test_a_configured_proxy_range_gives_one_bucket_per_forwarded_client(
    gate: FakeGate,
) -> None:
    settings = Settings(_env_file=None, public_demo=True, trusted_proxy_cidrs="10.0.0.0/8")
    app = create_app(settings=settings, engine=make_engine())
    with TestClient(app, client=("10.0.0.5", 40000)) as client:
        for _ in range(CUSTOM_SCANS_PER_HOUR):
            assert (
                client.post(
                    "/api/v1/scans",
                    json={"bundle": BUNDLE},
                    headers={"X-Forwarded-For": "198.51.100.1"},
                ).status_code
                == 202
            )
        assert (
            client.post(
                "/api/v1/scans",
                json={"bundle": BUNDLE},
                headers={"X-Forwarded-For": "198.51.100.1"},
            ).status_code
            == 429
        )
        assert (
            client.post(
                "/api/v1/scans",
                json={"bundle": BUNDLE},
                headers={"X-Forwarded-For": "198.51.100.2"},
            ).status_code
            == 202
        )


def test_only_the_last_forwarded_entry_counts(gate: FakeGate) -> None:
    """The proxy must overwrite X-Forwarded-For; earlier entries are the client's."""
    app = make_app()
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        for index in range(CUSTOM_SCANS_PER_HOUR):
            assert (
                client.post(
                    "/api/v1/scans",
                    json={"bundle": BUNDLE},
                    headers={"X-Forwarded-For": f"203.0.113.{index}, 127.0.0.1"},
                ).status_code
                == 202
            )
        forged = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "203.0.113.99, 127.0.0.1"},
        )

    assert forged.status_code == 429


def test_a_trusted_proxy_forwarded_for_selects_the_client(gate: FakeGate) -> None:
    app = make_app()
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        for _ in range(CUSTOM_SCANS_PER_HOUR):
            assert (
                client.post(
                    "/api/v1/scans",
                    json={"bundle": BUNDLE},
                    headers={"X-Forwarded-For": "198.51.100.1"},
                ).status_code
                == 202
            )
        assert (
            client.post(
                "/api/v1/scans",
                json={"bundle": BUNDLE},
                headers={"X-Forwarded-For": "198.51.100.1"},
            ).status_code
            == 429
        )
        assert (
            client.post(
                "/api/v1/scans",
                json={"bundle": BUNDLE},
                headers={"X-Forwarded-For": "198.51.100.2"},
            ).status_code
            == 202
        )


def test_an_ipv6_prefix_does_not_evade_the_custom_limit(gate: FakeGate) -> None:
    app = make_app()
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        for index in range(CUSTOM_SCANS_PER_HOUR):
            assert (
                client.post(
                    "/api/v1/scans",
                    json={"bundle": BUNDLE},
                    headers={"X-Forwarded-For": f"2001:db8:1:2::{index + 1}"},
                ).status_code
                == 202
            )
        same_prefix = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "2001:db8:1:2::ffff"},
        )
        other_prefix = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "2001:db8:1:3::1"},
        )

    assert same_prefix.status_code == 429
    assert other_prefix.status_code == 202


def test_ipv4_mapped_addresses_get_distinct_buckets(gate: FakeGate) -> None:
    app = make_app()
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        for _ in range(CUSTOM_SCANS_PER_HOUR):
            assert (
                client.post(
                    "/api/v1/scans",
                    json={"bundle": BUNDLE},
                    headers={"X-Forwarded-For": "::ffff:203.0.113.5"},
                ).status_code
                == 202
            )
        same_client = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "::ffff:203.0.113.5"},
        )
        other_client = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "::ffff:198.51.100.9"},
        )

    assert same_client.status_code == 429
    assert other_client.status_code == 202


def test_the_fixture_limit_is_30_per_hour(gate: FakeGate) -> None:
    app = make_app()
    with TestClient(app, client=("203.0.113.30", 40000)) as client:
        allowed = [
            client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})
            for _ in range(FIXTURE_SCANS_PER_HOUR)
        ]
        refused = client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})

    assert [response.status_code for response in allowed] == [202] * FIXTURE_SCANS_PER_HOUR
    assert refused.status_code == 429
    assert int(refused.headers["retry-after"]) >= 1


def test_a_malformed_scan_payload_is_rate_limited_without_using_the_daily_budget(
    gate: FakeGate,
) -> None:
    app = make_app(limits=LimitsConfig(daily_scan_budget=1))
    malformed = {"bundle": BUNDLE, "fixture_id": FIXTURE.spec.id}
    with TestClient(app, client=("203.0.113.40", 40000)) as client:
        rejected = [
            client.post("/api/v1/scans", json=malformed) for _ in range(REJECTED_SCANS_PER_HOUR)
        ]
        refused = client.post("/api/v1/scans", json=malformed)
        allowed = client.post("/api/v1/scans", json={"bundle": BUNDLE})

    assert [response.status_code for response in rejected] == [422] * REJECTED_SCANS_PER_HOUR
    assert refused.status_code == 429
    assert int(refused.headers["retry-after"]) >= 1
    assert allowed.status_code == 202
    assert len(gate.calls) == 1


# --- daily budget and replay -----------------------------------------------------------


def test_the_daily_budget_replays_a_stored_fixture_result(gate: FakeGate) -> None:
    app = make_app(limits=LimitsConfig(daily_scan_budget=1))
    # A trusted proxy and three client addresses prove the budget is global across IPs.
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        first = client.post(
            "/api/v1/scans",
            json={"fixture_id": FIXTURE.spec.id},
            headers={"X-Forwarded-For": "198.51.100.10"},
        )
        assert first.status_code == 202
        scan_id = first.json()["scan_id"]
        assert poll(client, scan_id)["status"] == "COMPLETED"

        replay = client.post(
            "/api/v1/scans",
            json={"fixture_id": FIXTURE.spec.id},
            headers={"X-Forwarded-For": "198.51.100.11"},
        )
        custom = client.post(
            "/api/v1/scans",
            json={"bundle": BUNDLE},
            headers={"X-Forwarded-For": "198.51.100.12"},
        )

    assert replay.status_code == 200
    assert replay.headers["x-raksa-replay"] == "true"
    assert replay.headers["x-raksa-replay-of"] == scan_id
    body = replay.json()
    assert body["scan_id"] == scan_id
    assert body["status"] == "COMPLETED"
    assert body["review_reason"] == REPLAY_NOTE
    assert "replay" in body["review_reason"].lower()
    assert custom.status_code == 429
    assert int(custom.headers["retry-after"]) >= 1
    assert len(gate.calls) == 1


def completed_scan(scan_id: str, verdict: Verdict) -> ScanResponse:
    """A COMPLETED response that carries the evidence `verdict` requires."""
    fields: dict[str, Any] = {"scan_id": scan_id, "status": "COMPLETED", "verdict": verdict}
    if verdict == "PATCHED_VERIFIED":
        fields["unified_diff"] = "--- a/app.py\n+++ b/app.py\n"
        fields["oracle_result"] = DualOracleResult(
            boot_ok=True,
            health_status=200,
            exploit_blocked=True,
            canary_leaked=False,
            smoke_tests_passed=True,
            promoted_smoke_count=1,
        )
    if verdict == "NEEDS_HUMAN_REVIEW":
        fields["review_reason"] = "no patch passed the oracle"
    if verdict == "ERROR_DEGRADED":
        fields["degraded_reason"] = "SANDBOX_UNAVAILABLE"
        fields["execution_mode"] = "DEGRADED_STATIC_ONLY"
    return ScanResponse.model_validate(fields)


class VerdictGate:
    """Stands in for `run_gate`: answers each scan with the next queued verdict."""

    def __init__(self, *verdicts: Verdict) -> None:
        self.verdicts = list(verdicts)
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, bundle: Any, **kwargs: Any) -> ScanResponse:
        self.calls.append({"bundle": bundle, **kwargs})
        return completed_scan(kwargs["scan_id"], self.verdicts.pop(0))


async def replay_service(monkeypatch: pytest.MonkeyPatch, gate: VerdictGate) -> ReplayScanService:
    monkeypatch.setattr(scans_module, "run_gate", gate)
    service = ReplayScanService(DEMO_SETTINGS, make_engine(), fixtures={FIXTURE.spec.id: FIXTURE})
    await service.start()
    return service


async def run_fixture_scan(service: ReplayScanService, fixture_id: str) -> ScanResponse:
    queued = await service.submit(ScanRequest(fixture_id=fixture_id))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        scan = await service.get(queued.scan_id)
        if scan is not None and scan.status in {"COMPLETED", "FAILED"}:
            return scan
        await asyncio.sleep(0.01)
    raise AssertionError("the scan never finished")


@pytest.mark.parametrize("verdict", ["PATCHED_VERIFIED", "PASS_NO_EXPLOIT_CONFIRMED"])
async def test_a_clean_fixture_verdict_is_remembered(
    monkeypatch: pytest.MonkeyPatch, verdict: Verdict
) -> None:
    gate = VerdictGate(verdict)
    service = await replay_service(monkeypatch, gate)
    try:
        scan = await run_fixture_scan(service, FIXTURE.spec.id)
    finally:
        await service.stop()

    stored = service.replay(FIXTURE.spec.id)
    assert stored is not None
    assert stored.scan_id == scan.scan_id
    assert stored.verdict == verdict
    assert service._fixture_of_scan == {}


@pytest.mark.parametrize("verdict", ["ERROR_DEGRADED", "NEEDS_HUMAN_REVIEW"])
async def test_a_transient_verdict_does_not_overwrite_a_clean_replay(
    monkeypatch: pytest.MonkeyPatch, verdict: Verdict
) -> None:
    gate = VerdictGate("PASS_NO_EXPLOIT_CONFIRMED", verdict)
    service = await replay_service(monkeypatch, gate)
    try:
        clean = await run_fixture_scan(service, FIXTURE.spec.id)
        transient = await run_fixture_scan(service, FIXTURE.spec.id)
    finally:
        await service.stop()

    assert transient.verdict == verdict
    stored = service.replay(FIXTURE.spec.id)
    assert stored is not None
    assert stored.scan_id == clean.scan_id
    assert stored.verdict == "PASS_NO_EXPLOIT_CONFIRMED"
    assert service._fixture_of_scan == {}


@pytest.mark.parametrize("verdict", ["ERROR_DEGRADED", "NEEDS_HUMAN_REVIEW"])
async def test_a_transient_verdict_alone_is_not_remembered(
    monkeypatch: pytest.MonkeyPatch, verdict: Verdict
) -> None:
    gate = VerdictGate(verdict)
    service = await replay_service(monkeypatch, gate)
    try:
        await run_fixture_scan(service, FIXTURE.spec.id)
    finally:
        await service.stop()

    assert service.replay(FIXTURE.spec.id) is None
    assert service._fixture_of_scan == {}


# --- security surface -------------------------------------------------------------------


def test_security_headers_csp_and_no_cors(gate: FakeGate) -> None:
    app = make_app()
    with TestClient(app) as client:
        health = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        preflight = client.options(
            "/api/v1/scans",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )

    assert health.status_code == 200
    for name, value in SECURITY_HEADERS.items():
        assert health.headers[name.lower()] == value
    assert "default-src 'self'" in health.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in health.headers["content-security-policy"]
    assert "access-control-allow-origin" not in health.headers
    assert "access-control-allow-origin" not in preflight.headers


def test_an_unhandled_error_returns_no_stack_trace(gate: FakeGate) -> None:
    class BrokenLedger(FakeLedger):
        async def get(self, scan_id: str) -> ScanResponse | None:
            raise RuntimeError("SECRET-DETAIL /srv/raksa/private.py")

    llm: StructuredLLM = None  # type: ignore[assignment]  # the fake gate never calls it
    engine = ScanEngine(llm, (), BrokenLedger())
    app = create_app(settings=DEMO_SETTINGS, engine=engine)

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/api/v1/scans/unknown")

    assert response.status_code == 500
    assert response.json() == {"detail": "internal server error"}
    for leaked in ("SECRET-DETAIL", "RuntimeError", "Traceback", "private.py"):
        assert leaked not in response.text
    assert "content-security-policy" in response.headers


def test_the_public_demo_never_hands_a_docker_runner_to_a_scan(gate: FakeGate) -> None:
    docker = DockerRunner()
    app = make_app(docker)
    with TestClient(app, client=("203.0.113.50", 40000)) as client:
        response = client.post("/api/v1/scans", json={"bundle": BUNDLE})

    assert response.status_code == 202
    assert gate.calls
    assert gate.calls[0]["runners"] == ()


def test_without_docker_runner_preserves_the_ephemeral_ledger_dir(tmp_path: Path) -> None:
    keep = object()
    engine = ScanEngine(
        None,  # type: ignore[arg-type]  # no scan runs here
        (keep, DockerRunner()),  # type: ignore[arg-type]
        FakeLedger(),
        ephemeral_ledger_dir=tmp_path,
    )

    stripped = without_docker_runner(engine)

    assert stripped.runners == (keep,)
    assert stripped.ephemeral_ledger_dir == tmp_path
    assert stripped.llm is engine.llm
    assert stripped.ledger is engine.ledger
