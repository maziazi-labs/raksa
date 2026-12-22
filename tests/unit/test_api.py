from pathlib import Path

from fastapi.testclient import TestClient

from api.main import create_app


def test_health(tmp_path: Path) -> None:
    response = TestClient(create_app(tmp_path / "missing")).get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_dashboard_is_served_without_hiding_the_api(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<h1>raksa</h1>")
    client = TestClient(create_app(tmp_path))
    assert "raksa" in client.get("/").text
    assert client.get("/api/v1/health").status_code == 200
