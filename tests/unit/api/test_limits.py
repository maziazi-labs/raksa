"""The public demo limits: body size, per-IP hourly limits and the daily budget."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api import limits as limits_module
from api import scans as scans_module
from api.limits import (
    CUSTOM_SCANS_PER_HOUR,
    DAILY_CUSTOM_BUDGET,
    DAILY_FIXTURE_BUDGET,
    FIXTURE_SCANS_PER_HOUR,
    MAX_REQUEST_BODY_BYTES,
    REJECTED_SCANS_PER_HOUR,
    REPLAY_NOTE,
    REPLAY_NOTE_SURGE,
    SECURITY_HEADERS,
    LimitsConfig,
    ReplayScanService,
    without_docker_runner,
)
from api.main import create_app
from api.scans import ScanEngine, ScanRequest
from raksa_core import __version__
from raksa_core.fixtures import load_fixture
from raksa_core.llm_client import StructuredLLM
from raksa_core.sandbox.docker_runner import DockerRunner
from raksa_core.schemas import DualOracleResult, ScanResponse, Verdict
from raksa_core.settings import Settings

ROOT = Path(__file__).resolve().parents[3]
REPLAYS = ROOT / "api" / "replays"
FIXTURE = load_fixture(ROOT / "fixtures" / "idor-invoice")
BENIGN_FIXTURE = load_fixture(ROOT / "fixtures" / "benign-admin-route")
BUNDLE = {"files": {"app.py": "print('x')"}, "entry_file": "app.py"}
DEMO_SETTINGS = Settings(_env_file=None, public_demo=True, total_scan_timeout_seconds=60)
CLI_CHECK = (
    f'uvx --from "git+https://github.com/maziazi-labs/raksa.git@v{__version__}" raksa check .'
)
CLI_GATE = f'uvx --from "git+https://github.com/maziazi-labs/raksa.git@v{__version__}" raksa gate .'


def recording(fixture_id: str = FIXTURE.spec.id) -> dict[str, Any]:
    return json.loads((REPLAYS / f"{fixture_id}.json").read_text(encoding="utf-8"))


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
        return completed_scan(kwargs["scan_id"], "PATCHED_VERIFIED")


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
    app = make_app(limits=LimitsConfig(daily_custom_budget=1))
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
    app = make_app(limits=LimitsConfig(daily_fixture_budget=1, daily_custom_budget=0))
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
    assert body["review_reason"].startswith(REPLAY_NOTE)
    assert "replay" in body["review_reason"].lower()
    assert f"recorded {recording()['recorded_at']}" in body["review_reason"]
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


async def replay_service(
    monkeypatch: pytest.MonkeyPatch, gate: VerdictGate, fixture: Any = FIXTURE
) -> ReplayScanService:
    monkeypatch.setattr(scans_module, "run_gate", gate)
    service = ReplayScanService(DEMO_SETTINGS, make_engine(), fixtures={fixture.spec.id: fixture})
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


@pytest.mark.parametrize(
    ("fixture", "verdict"),
    [
        (FIXTURE, "PATCHED_VERIFIED"),
        (BENIGN_FIXTURE, "PASS_NO_EXPLOIT_CONFIRMED"),
    ],
)
async def test_a_clean_fixture_verdict_is_remembered(
    monkeypatch: pytest.MonkeyPatch, fixture: Any, verdict: Verdict
) -> None:
    gate = VerdictGate(verdict)
    service = await replay_service(monkeypatch, gate, fixture)
    try:
        scan = await run_fixture_scan(service, fixture.spec.id)
    finally:
        await service.stop()

    stored = service.replay(fixture.spec.id)
    assert stored is not None
    assert stored.scan_id == scan.scan_id
    assert stored.verdict == verdict
    assert service._fixture_of_scan == {}


async def test_a_recorded_scan_is_available_before_any_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = VerdictGate()
    service = await replay_service(monkeypatch, gate)
    try:
        stored = service.replay(FIXTURE.spec.id)
    finally:
        await service.stop()

    recorded = recording()
    assert stored is not None
    assert stored.scan_id == recorded["response"]["scan_id"]
    assert stored.status == "COMPLETED"
    assert stored.verdict == FIXTURE.spec.expected_verdict
    assert stored.execution_mode == recorded["execution_mode"]
    assert any(trace.phase == "exploit" for trace in stored.transcripts)
    assert any(stage.latency_ms is not None for stage in stored.stages)
    assert stored.review_reason is not None
    assert stored.review_reason.startswith("replay:")
    assert recorded["recorded_at"] in stored.review_reason
    assert gate.calls == []


async def test_a_scan_with_another_clean_verdict_does_not_overwrite_the_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # `idor-invoice` expects PATCHED_VERIFIED, so a PASS must not become its replay.
    gate = VerdictGate("PASS_NO_EXPLOIT_CONFIRMED")
    service = await replay_service(monkeypatch, gate)
    try:
        mismatched = await run_fixture_scan(service, FIXTURE.spec.id)
    finally:
        await service.stop()

    stored = service.replay(FIXTURE.spec.id)
    assert stored is not None
    assert stored.scan_id == recording()["response"]["scan_id"]
    assert stored.verdict == FIXTURE.spec.expected_verdict
    assert mismatched.scan_id != stored.scan_id


@pytest.mark.parametrize("verdict", ["ERROR_DEGRADED", "NEEDS_HUMAN_REVIEW"])
async def test_a_transient_verdict_does_not_overwrite_a_clean_replay(
    monkeypatch: pytest.MonkeyPatch, verdict: Verdict
) -> None:
    gate = VerdictGate("PATCHED_VERIFIED", verdict)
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
    assert stored.verdict == "PATCHED_VERIFIED"
    assert service._fixture_of_scan == {}


@pytest.mark.parametrize("verdict", ["ERROR_DEGRADED", "NEEDS_HUMAN_REVIEW"])
async def test_a_transient_verdict_alone_is_not_remembered(
    monkeypatch: pytest.MonkeyPatch, verdict: Verdict
) -> None:
    gate = VerdictGate(verdict)
    service = await replay_service(monkeypatch, gate)
    try:
        transient = await run_fixture_scan(service, FIXTURE.spec.id)
    finally:
        await service.stop()

    stored = service.replay(FIXTURE.spec.id)
    assert stored is not None
    assert stored.scan_id == recording()["response"]["scan_id"]
    assert stored.scan_id != transient.scan_id
    assert service._fixture_of_scan == {}


# --- surge fallbacks --------------------------------------------------------------------


class HangingGate:
    """Stands in for `run_gate`: every scan stays RUNNING until it is cancelled."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, bundle: Any, **kwargs: Any) -> ScanResponse:
        self.calls.append({"bundle": bundle, **kwargs})
        await asyncio.sleep(60)
        raise AssertionError("a hanging scan must be cancelled at shutdown")


@pytest.fixture
def hanging_gate(monkeypatch: pytest.MonkeyPatch) -> HangingGate:
    fake = HangingGate()
    monkeypatch.setattr(scans_module, "run_gate", fake)
    return fake


def wait_for_active(app: Any, count: int) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if app.state.scans.active_scans == count:
            return
        time.sleep(0.01)
    raise AssertionError(f"the service never reached {count} active scans")


def test_fixture_and_custom_daily_budgets_are_split_70_30() -> None:
    assert DAILY_FIXTURE_BUDGET == 70
    assert DAILY_CUSTOM_BUDGET == 30


def test_fixture_and_custom_daily_budgets_are_tracked_independently(gate: FakeGate) -> None:
    app = make_app(limits=LimitsConfig(daily_fixture_budget=1, daily_custom_budget=1))
    with TestClient(app, client=("203.0.113.61", 40000)) as client:
        first_fixture = client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})
        assert first_fixture.status_code == 202
        assert poll(client, first_fixture.json()["scan_id"])["status"] == "COMPLETED"
        fixture_exhausted = client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})
        first_custom = client.post("/api/v1/scans", json={"bundle": BUNDLE})
        assert first_custom.status_code == 202
        assert poll(client, first_custom.json()["scan_id"])["status"] == "COMPLETED"
        custom_exhausted = client.post("/api/v1/scans", json={"bundle": BUNDLE})

    assert fixture_exhausted.status_code == 200
    assert fixture_exhausted.headers["x-raksa-replay"] == "true"
    assert fixture_exhausted.json()["review_reason"].startswith(REPLAY_NOTE)
    assert "recorded " in fixture_exhausted.json()["review_reason"]
    assert custom_exhausted.status_code == 429
    assert custom_exhausted.headers["retry-after"]
    assert len(gate.calls) == 2


def test_a_recorded_fixture_scan_serves_on_a_cold_start(gate: FakeGate) -> None:
    recorded = recording()
    app = make_app(limits=LimitsConfig(daily_fixture_budget=0))
    with TestClient(app) as client:
        response = client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})
        body = response.json()
        scan_id = body["scan_id"]
        fetched = client.get(f"/api/v1/scans/{scan_id}")
        exported_md = client.get(f"/api/v1/scans/{scan_id}/export", params={"format": "md"})
        exported_json = client.get(f"/api/v1/scans/{scan_id}/export", params={"format": "json"})

    assert response.status_code == 200
    assert response.headers["x-raksa-replay"] == "true"
    assert response.headers["x-raksa-replay-of"] == scan_id
    assert scan_id == recorded["response"]["scan_id"]
    assert body["status"] == "COMPLETED"
    assert body["verdict"] == FIXTURE.spec.expected_verdict
    assert body["execution_mode"] == "LIVE_DOCKER_SANDBOX"
    assert body["execution_mode"] == recorded["execution_mode"]
    assert any(trace["phase"] == "exploit" for trace in body["transcripts"])
    assert any(stage["latency_ms"] is not None for stage in body["stages"])
    assert body["review_reason"].startswith(REPLAY_NOTE)
    assert f"recorded {recorded['recorded_at']}" in body["review_reason"]
    assert gate.calls == []
    assert fetched.status_code == 200
    assert fetched.json() == body
    assert exported_md.status_code == 200
    assert scan_id in exported_md.text
    assert exported_json.status_code == 200
    assert exported_json.json()["scan_id"] == scan_id


def test_a_fixture_without_a_recording_answers_429_with_cli_fallback(gate: FakeGate) -> None:
    assert not (REPLAYS / f"{BENIGN_FIXTURE.spec.id}.json").exists()
    app = make_app(limits=LimitsConfig(daily_fixture_budget=0))
    with TestClient(app) as client:
        response = client.post("/api/v1/scans", json={"fixture_id": BENIGN_FIXTURE.spec.id})

    assert response.status_code == 429
    body = response.json()
    assert body["fallback"] == {"check": CLI_CHECK, "gate": CLI_GATE}
    assert gate.calls == []


def test_a_fixture_without_a_recording_answers_429_during_surge(
    hanging_gate: HangingGate,
) -> None:
    app = make_app(limits=LimitsConfig(daily_fixture_budget=10, daily_custom_budget=10))
    with TestClient(app, client=("203.0.113.69", 40000)) as client:
        for _ in range(3):
            assert client.post("/api/v1/scans", json={"bundle": BUNDLE}).status_code == 202
        wait_for_active(app, 3)
        response = client.post("/api/v1/scans", json={"fixture_id": BENIGN_FIXTURE.spec.id})
        calls_after = len(hanging_gate.calls)

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) >= 1
    assert response.json()["fallback"] == {"check": CLI_CHECK, "gate": CLI_GATE}
    assert calls_after == 3


def test_a_recording_that_fails_validation_is_not_served(
    monkeypatch: pytest.MonkeyPatch, gate: FakeGate, tmp_path: Path
) -> None:
    (tmp_path / "idor-invoice.json").write_text(
        (REPLAYS / "idor-invoice.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    broken = recording()
    broken["fixture_id"] = BENIGN_FIXTURE.spec.id
    broken["response"]["verdict"] = "NOT_A_VERDICT"
    (tmp_path / f"{BENIGN_FIXTURE.spec.id}.json").write_text(json.dumps(broken), encoding="utf-8")
    monkeypatch.setattr(limits_module, "REPLAYS_DIR", tmp_path)
    app = make_app(limits=LimitsConfig(daily_fixture_budget=0))
    with TestClient(app) as client:
        valid = client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})
        invalid = client.post("/api/v1/scans", json={"fixture_id": BENIGN_FIXTURE.spec.id})

    assert valid.status_code == 200
    assert invalid.status_code == 429
    assert invalid.json()["fallback"] == {"check": CLI_CHECK, "gate": CLI_GATE}
    assert gate.calls == []


def test_a_live_replay_does_not_relabel_the_original_scan(gate: FakeGate) -> None:
    app = make_app(limits=LimitsConfig(daily_fixture_budget=1, daily_custom_budget=0))
    with TestClient(app, client=("203.0.113.70", 40000)) as client:
        first = client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})
        assert first.status_code == 202
        scan_id = first.json()["scan_id"]
        assert poll(client, scan_id)["status"] == "COMPLETED"
        replay = client.post("/api/v1/scans", json={"fixture_id": FIXTURE.spec.id})
        original = client.get(f"/api/v1/scans/{scan_id}")
        exported = client.get(f"/api/v1/scans/{scan_id}/export", params={"format": "json"})

    assert replay.status_code == 200
    assert replay.json()["review_reason"].startswith(REPLAY_NOTE)
    assert original.status_code == 200
    assert original.json()["review_reason"] is None
    assert exported.status_code == 200
    assert "replay:" not in exported.text


def test_fixture_scans_replay_during_surge_concurrency(hanging_gate: HangingGate) -> None:
    app = make_app(limits=LimitsConfig(daily_fixture_budget=1, daily_custom_budget=10))
    with TestClient(app, client=("203.0.113.62", 40000)) as client:
        for _ in range(3):
            assert client.post("/api/v1/scans", json={"bundle": BUNDLE}).status_code == 202
        wait_for_active(app, 3)
        response = client.post(
            "/api/v1/scans",
            json={"fixture_id": FIXTURE.spec.id, "force_live": True},
        )
        calls_after = len(hanging_gate.calls)

    assert response.status_code == 200
    assert response.headers["x-raksa-replay"] == "true"
    body = response.json()
    assert body["verdict"] == FIXTURE.spec.expected_verdict
    assert body["review_reason"].startswith(REPLAY_NOTE_SURGE)
    assert f"recorded {recording()['recorded_at']}" in body["review_reason"]
    assert "surge" in body["review_reason"].lower()
    assert calls_after == 3


def test_custom_scans_get_a_fast_429_with_cli_fallback_during_surge(
    hanging_gate: HangingGate,
) -> None:
    app = make_app(limits=LimitsConfig(daily_custom_budget=10))
    with TestClient(app, client=("203.0.113.63", 40000)) as client:
        for _ in range(3):
            assert client.post("/api/v1/scans", json={"bundle": BUNDLE}).status_code == 202
        wait_for_active(app, 3)
        response = client.post("/api/v1/scans", json={"bundle": BUNDLE})
        calls_after = len(hanging_gate.calls)

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) >= 1
    body = response.json()
    assert "surge" in body["detail"].lower()
    assert body["fallback"] == {"check": CLI_CHECK, "gate": CLI_GATE}
    assert calls_after == 3


def test_custom_budget_exhaustion_returns_429_with_cli_fallback(gate: FakeGate) -> None:
    app = make_app(limits=LimitsConfig(daily_custom_budget=1))
    with TestClient(app, client=("203.0.113.64", 40000)) as client:
        first = client.post("/api/v1/scans", json={"bundle": BUNDLE})
        assert first.status_code == 202
        assert poll(client, first.json()["scan_id"])["status"] == "COMPLETED"
        second = client.post("/api/v1/scans", json={"bundle": BUNDLE})

    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1
    body = second.json()
    assert "daily" in body["detail"].lower()
    assert body["fallback"] == {"check": CLI_CHECK, "gate": CLI_GATE}


# --- secret guard -----------------------------------------------------------------------


SECRET_SNIPPETS = [
    "print('sk-fake')",
    "print('ghp_fake')",
    "print('github_pat_fake')",
    "print('AIzaFake')",
    "print('AKIAfake')",
    "print('xoxb-fake')",
    'print("-----BEGIN PRIVATE KEY-----")',
]


@pytest.mark.parametrize("snippet", SECRET_SNIPPETS)
def test_pasted_code_with_a_secret_prefix_is_rejected_with_422(
    gate: FakeGate, snippet: str
) -> None:
    app = make_app()
    bundle = {"files": {"app.py": snippet + "\n"}, "entry_file": "app.py"}
    with TestClient(app, client=("203.0.113.65", 40000)) as client:
        response = client.post("/api/v1/scans", json={"bundle": bundle})

    assert response.status_code == 422
    body = response.json()
    assert "secret" in body["detail"].lower()
    assert snippet not in response.text
    assert gate.calls == []


def test_a_secret_rejection_does_not_use_the_custom_budget(gate: FakeGate) -> None:
    app = make_app(limits=LimitsConfig(daily_custom_budget=1))
    secret_bundle = {"files": {"app.py": "print('sk-fake')\n"}, "entry_file": "app.py"}
    with TestClient(app, client=("203.0.113.66", 40000)) as client:
        rejected = client.post("/api/v1/scans", json={"bundle": secret_bundle})
        allowed = client.post("/api/v1/scans", json={"bundle": BUNDLE})

    assert rejected.status_code == 422
    assert allowed.status_code == 202
    assert len(gate.calls) == 1


def test_a_secret_is_rejected_before_an_exhausted_budget(gate: FakeGate) -> None:
    app = make_app(limits=LimitsConfig(daily_custom_budget=0))
    secret_bundle = {"files": {"app.py": "print('sk-fake')\n"}, "entry_file": "app.py"}
    with TestClient(app, client=("203.0.113.68", 40000)) as client:
        response = client.post("/api/v1/scans", json={"bundle": secret_bundle})

    assert response.status_code == 422
    assert gate.calls == []


def test_benign_code_with_sk_inside_a_word_is_not_rejected(gate: FakeGate) -> None:
    app = make_app()
    bundle = {
        "files": {"app.py": "MESSAGE = 'task-based risk-free disk-space'\n"},
        "entry_file": "app.py",
    }
    with TestClient(app, client=("203.0.113.67", 40000)) as client:
        response = client.post("/api/v1/scans", json={"bundle": bundle})

    assert response.status_code == 202
    assert len(gate.calls) == 1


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
