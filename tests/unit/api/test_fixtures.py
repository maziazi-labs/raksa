"""Tests for the fixture picker endpoint."""

from pathlib import Path

import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.fixtures import create_fixtures_router
from raksa_core.fixtures import DEFAULT_FIXTURES_DIR, list_fixtures

APP_SOURCE = """\
from fastapi import FastAPI

app = FastAPI()

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
"""

PUBLIC_FIELDS = {"id", "title", "summary", "vuln_class", "source"}


def _write_fixture(root: Path, fixture_id: str, vuln_class: str | None = "idor") -> None:
    directory = root / fixture_id
    directory.mkdir(parents=True)
    (directory / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    spec = {
        "id": fixture_id,
        "title": f"Title of {fixture_id}",
        "summary": f"Summary of {fixture_id}.",
        "vuln_class": vuln_class,
        "expected_verdict": "PATCHED_VERIFIED" if vuln_class else "PASS_NO_EXPLOIT_CONFIRMED",
        "attack_plan": {
            "attacks": [
                {
                    "method": "GET",
                    "path": "/secret-attack-path",
                    "vuln_class": vuln_class or "idor",
                    "target_canary_type": "sqlite_secret",
                }
            ],
            "benign_smoke_requests": [{"method": "GET", "path": "/health"}],
        },
        "smoke_requests": [{"method": "GET", "path": "/health"}],
        "tenant_a_headers": {"Authorization": "Bearer fake-tenant-a-token"},
    }
    (directory / "fixture.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")


def _client(fixtures_dir: Path) -> TestClient:
    app = FastAPI()
    app.include_router(create_fixtures_router(fixtures_dir))
    return TestClient(app)


def test_lists_every_fixture_with_the_public_fields(tmp_path: Path) -> None:
    _write_fixture(tmp_path, "idor-invoice")
    _write_fixture(tmp_path, "benign-echo", vuln_class=None)

    response = _client(tmp_path).get("/api/v1/fixtures")

    assert response.status_code == 200
    body = response.json()
    assert [item["id"] for item in body] == ["benign-echo", "idor-invoice"]
    assert body[0] == {
        "id": "benign-echo",
        "title": "Title of benign-echo",
        "summary": "Summary of benign-echo.",
        "vuln_class": None,
        "source": APP_SOURCE,
    }
    assert body[1]["vuln_class"] == "idor"


def test_does_not_leak_the_verdict_the_attack_plan_or_tenant_headers(tmp_path: Path) -> None:
    _write_fixture(tmp_path, "idor-invoice")

    response = _client(tmp_path).get("/api/v1/fixtures")

    assert response.status_code == 200
    assert {key for item in response.json() for key in item} == PUBLIC_FIELDS
    for hidden in (
        "PATCHED_VERIFIED",
        "expected_verdict",
        "attack_plan",
        "secret-attack-path",
        "fake-tenant-a-token",
    ):
        assert hidden not in response.text


def test_the_source_is_only_the_app_file(tmp_path: Path) -> None:
    _write_fixture(tmp_path, "idor-invoice")

    (item,) = _client(tmp_path).get("/api/v1/fixtures").json()

    assert item["source"] == APP_SOURCE
    assert "expected_verdict" not in item["source"]


def test_an_invalid_fixture_is_a_503_without_a_path_or_detail(tmp_path: Path) -> None:
    _write_fixture(tmp_path, "idor-invoice")
    (tmp_path / "idor-invoice" / "fixture.yaml").write_text("id: [unterminated", encoding="utf-8")

    response = _client(tmp_path).get("/api/v1/fixtures")

    assert response.status_code == 503
    assert str(tmp_path) not in response.text
    assert "unterminated" not in response.text


def test_a_missing_directory_is_a_503(tmp_path: Path) -> None:
    response = _client(tmp_path / "missing").get("/api/v1/fixtures")

    assert response.status_code == 503


def test_the_fixtures_are_loaded_once(tmp_path: Path) -> None:
    _write_fixture(tmp_path, "idor-invoice")
    client = _client(tmp_path)
    first = client.get("/api/v1/fixtures").json()

    _write_fixture(tmp_path, "idor-other")

    assert client.get("/api/v1/fixtures").json() == first


@pytest.mark.parametrize("method", ["post", "put", "delete"])
def test_the_endpoint_is_read_only(tmp_path: Path, method: str) -> None:
    _write_fixture(tmp_path, "idor-invoice")

    assert getattr(_client(tmp_path), method)("/api/v1/fixtures").status_code == 405


def test_the_built_in_fixtures_are_all_served() -> None:
    expected = {fixture.spec.id for fixture in list_fixtures()}

    body = _client(DEFAULT_FIXTURES_DIR).get("/api/v1/fixtures").json()

    assert {item["id"] for item in body} == expected
    assert len(body) >= 12
    assert all(set(item) == PUBLIC_FIELDS for item in body)
