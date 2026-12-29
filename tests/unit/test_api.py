import logging
import threading
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api import scans as scans_module
from api.main import create_app
from raksa_core.sandbox.daytona_factory import ExecResult, SandboxRef, SandboxSpec
from raksa_core.settings import Settings


def test_health(tmp_path: Path) -> None:
    response = TestClient(create_app(tmp_path / "missing")).get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_dashboard_is_served_without_hiding_the_api(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<h1>raksa</h1>")
    client = TestClient(create_app(tmp_path))
    assert "raksa" in client.get("/").text
    assert client.get("/api/v1/health").status_code == 200


def test_app_serves_the_fixture_picker(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "missing"))

    response = client.get("/api/v1/fixtures")

    assert response.status_code == 200
    assert "idor-invoice" in [item["id"] for item in response.json()]


class _RunningScans:
    running = True

    async def get(self, _scan_id: str) -> None:
        return None


def test_app_serves_the_report_export_route(tmp_path: Path) -> None:
    app = create_app(tmp_path / "missing")
    app.state.scans = _RunningScans()
    client = TestClient(app)

    response = client.get(f"/api/v1/scans/{'a' * 43}/export?format=md")

    assert response.status_code == 404
    assert response.json()["detail"] == "unknown scan"


def test_empty_web_dist_does_not_serve_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "private.txt").write_text("secret")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RAKSA_WEB_DIST", "")

    settings = Settings(_env_file=None)

    assert settings.web_dist != Path(".")
    assert TestClient(create_app(settings=settings)).get("/private.txt").status_code == 404


def test_the_dashboard_path_comes_from_settings(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<h1>raksa</h1>")

    client = TestClient(create_app(settings=Settings(_env_file=None, web_dist=tmp_path)))

    assert "raksa" in client.get("/").text


# --- the sweep of stale daytona sandboxes at start-up ---------------------


class FakeDaytonaFactory:
    """A Daytona account with a fixed list of sandboxes and a record of calls."""

    def __init__(self, *sandboxes: SandboxRef, failure: Exception | None = None) -> None:
        self.sandboxes = list(sandboxes)
        self.failure = failure
        self.calls: list[str] = []
        self.deleted: list[str] = []

    def create(self, spec: SandboxSpec) -> str:
        self.calls.append("create")
        raise AssertionError("the sweep must not create a sandbox")

    def exec(self, sandbox_id: str, command: str, timeout: int) -> ExecResult:
        self.calls.append("exec")
        raise AssertionError("the sweep must not run a command")

    def upload(self, sandbox_id: str, files: Mapping[str, bytes]) -> None:
        self.calls.append("upload")
        raise AssertionError("the sweep must not upload a file")

    def delete(self, sandbox_id: str) -> None:
        self.calls.append("delete")
        self.deleted.append(sandbox_id)

    def list(self, labels: Mapping[str, str]) -> Sequence[SandboxRef]:
        self.calls.append("list")
        if self.failure is not None:
            raise self.failure
        return self.sandboxes


def api_settings(tmp_path: Path, **overrides: Any) -> Settings:
    """Settings that start the API offline, with its files under `tmp_path`."""
    values: dict[str, Any] = {
        "web_dist": tmp_path / "missing",
        "ledger_path": tmp_path / "ledger.sqlite3",
        "llm_api_key": "test-key",
        "daytona_api_key": "test-daytona-key",
        "public_demo": False,
        "total_scan_timeout_seconds": 60,
    }
    return Settings(_env_file=None, **values | overrides)


def daytona_spy(monkeypatch: pytest.MonkeyPatch) -> tuple[list[str], FakeDaytonaFactory]:
    """Replace the Daytona factory with one that records any use of it."""
    created: list[str] = []
    factory = FakeDaytonaFactory()

    def build(_settings: Settings) -> FakeDaytonaFactory:
        created.append("DaytonaV0Factory")
        return factory

    monkeypatch.setattr(scans_module, "DaytonaV0Factory", build)
    return created, factory


def test_the_api_deletes_the_stale_daytona_sandboxes_when_it_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime.now(UTC)
    factory = FakeDaytonaFactory(
        SandboxRef("stale-one", now - timedelta(seconds=120)),
        SandboxRef("stale-two", now - timedelta(seconds=61)),
        SandboxRef("young", now - timedelta(seconds=30)),
    )
    monkeypatch.setattr(scans_module, "DaytonaV0Factory", lambda _settings: factory)
    settings = api_settings(tmp_path, sandbox_preference="daytona")

    with TestClient(create_app(settings=settings)) as client:
        assert client.get("/api/v1/health").status_code == 200

    assert factory.deleted == ["stale-one", "stale-two"]
    assert factory.calls == ["list", "delete", "delete"]


def test_a_failing_daytona_list_leaves_the_api_up_and_the_key_out_of_the_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    failure = RuntimeError("daytona is down; key test-daytona-key")
    factory = FakeDaytonaFactory(failure=failure)
    monkeypatch.setattr(scans_module, "DaytonaV0Factory", lambda _settings: factory)
    settings = api_settings(tmp_path, sandbox_preference="daytona")

    with (
        caplog.at_level(logging.WARNING, logger="raksa"),
        TestClient(create_app(settings=settings)) as client,
    ):
        assert client.get("/api/v1/health").status_code == 200

    assert "the stale sandboxes were not listed: RuntimeError" in caplog.text
    assert "test-daytona-key" not in caplog.text


def test_a_slow_daytona_list_does_not_keep_the_api_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered, release = threading.Event(), threading.Event()

    class SlowFactory(FakeDaytonaFactory):
        def list(self, labels: Mapping[str, str]) -> Sequence[SandboxRef]:
            entered.set()
            release.wait(5)
            return []

    factory = SlowFactory()
    monkeypatch.setattr(scans_module, "DaytonaV0Factory", lambda _settings: factory)
    monkeypatch.setattr(scans_module, "SWEEP_TIMEOUT_SECONDS", 0.5)
    settings = api_settings(tmp_path, sandbox_preference="daytona")
    with TestClient(create_app(settings=settings)) as client:
        try:
            assert entered.is_set()
            assert client.get("/api/v1/health").status_code == 200
        finally:
            release.set()


def test_a_docker_only_api_never_calls_daytona(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created, factory = daytona_spy(monkeypatch)
    monkeypatch.setattr(scans_module.shutil, "which", lambda _name: "/usr/bin/docker")
    settings = api_settings(tmp_path, sandbox_preference="docker")

    with TestClient(create_app(settings=settings)) as client:
        assert client.get("/api/v1/health").status_code == 200

    assert created == []
    assert factory.calls == []


def test_a_degraded_api_never_calls_daytona(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created, factory = daytona_spy(monkeypatch)
    monkeypatch.setattr(scans_module.shutil, "which", lambda _name: None)
    settings = api_settings(tmp_path, daytona_api_key="")

    with TestClient(create_app(settings=settings)) as client:
        assert client.get("/api/v1/health").status_code == 200

    assert created == []
    assert factory.calls == []
