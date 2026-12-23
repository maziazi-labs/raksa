from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import create_app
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
