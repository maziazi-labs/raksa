"""Tests for the fixture format and its loader."""

import sys
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from raksa_core import fixtures as fixtures_module
from raksa_core.fixtures import (
    FIXTURE_FILENAME,
    FixtureError,
    FixtureSpec,
    list_fixtures,
    load_fixture,
)
from raksa_core.schemas import HttpAttackSpec, HttpRequestSpec

# Obviously fake tokens: no secret scanner may read these as credentials.
TENANT_A_HEADERS = {"Authorization": "Bearer fake-tenant-a-token"}
TENANT_B_HEADERS = {"Authorization": "Bearer fake-tenant-b-token"}

APP_SOURCE = """\
from fastapi import FastAPI

app = FastAPI()

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
"""


def _fixture_yaml(fixture_id: str = "idor-invoice") -> dict[str, object]:
    return {
        "id": fixture_id,
        "title": "Invoice IDOR",
        "summary": "Tenant A reads an invoice owned by tenant B.",
        "vuln_class": "idor",
        "expected_verdict": "PATCHED_VERIFIED",
        "attack_plan": {
            "attacks": [
                {
                    "method": "GET",
                    "path": "/invoices/2",
                    "headers": TENANT_A_HEADERS,
                    "vuln_class": "idor",
                    "target_canary_type": "tenant_b",
                }
            ],
            "benign_smoke_requests": [
                {"method": "GET", "path": "/health"},
            ],
        },
        "smoke_requests": [
            {"method": "GET", "path": "/invoices/1", "headers": TENANT_A_HEADERS},
            {"method": "GET", "path": "/invoices/2", "headers": TENANT_B_HEADERS},
        ],
        "tenant_a_headers": TENANT_A_HEADERS,
        "tenant_b_headers": TENANT_B_HEADERS,
    }


def _write_fixture(
    root: Path,
    fixture_id: str = "idor-invoice",
    *,
    spec: dict[str, object] | None = None,
    raw_yaml: str | None = None,
    app_source: str = APP_SOURCE,
) -> Path:
    directory = root / fixture_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "app.py").write_text(app_source, encoding="utf-8")
    content = (
        raw_yaml if raw_yaml is not None else yaml.safe_dump(spec or _fixture_yaml(fixture_id))
    )
    (directory / FIXTURE_FILENAME).write_text(content, encoding="utf-8")
    return directory


def test_a_fixture_is_validated_and_becomes_a_bundle_with_fixture_id(tmp_path: Path) -> None:
    directory = _write_fixture(tmp_path)

    fixture = load_fixture(directory)

    assert fixture.spec.id == "idor-invoice"
    assert fixture.spec.title == "Invoice IDOR"
    assert fixture.spec.vuln_class == "idor"
    assert fixture.spec.expected_verdict == "PATCHED_VERIFIED"
    assert fixture.spec.tenant_a_headers == TENANT_A_HEADERS
    assert fixture.spec.tenant_b_headers == TENANT_B_HEADERS
    assert fixture.spec.attack_plan.attacks[0] == HttpAttackSpec(
        method="GET",
        path="/invoices/2",
        headers=TENANT_A_HEADERS,
        vuln_class="idor",
        target_canary_type="tenant_b",
    )
    assert fixture.spec.smoke_requests[0] == HttpRequestSpec(
        method="GET", path="/invoices/1", headers=TENANT_A_HEADERS
    )
    assert fixture.bundle.entry_file == "app.py"
    assert fixture.bundle.files == {"app.py": APP_SOURCE}
    assert fixture.bundle.fixture_id == "idor-invoice"


def test_a_benign_fixture_allows_a_null_vuln_class(tmp_path: Path) -> None:
    spec = _fixture_yaml("benign-parameterized")
    spec["vuln_class"] = None
    spec["expected_verdict"] = "PASS_NO_EXPLOIT_CONFIRMED"
    _write_fixture(tmp_path, "benign-parameterized", spec=spec)

    fixture = load_fixture(tmp_path / "benign-parameterized")

    assert fixture.spec.vuln_class is None
    assert fixture.spec.expected_verdict == "PASS_NO_EXPLOIT_CONFIRMED"
    assert fixture.bundle.fixture_id == "benign-parameterized"


def test_list_fixtures_loads_every_directory_and_skips_files(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Fixtures\n", encoding="utf-8")
    _write_fixture(tmp_path, "sqli-search")
    _write_fixture(tmp_path, "idor-invoice")

    fixtures = list_fixtures(tmp_path)

    assert [fixture.spec.id for fixture in fixtures] == ["idor-invoice", "sqli-search"]
    assert {fixture.bundle.fixture_id for fixture in fixtures} == {"idor-invoice", "sqli-search"}


def test_list_fixtures_loads_every_directory_in_the_real_fixtures_root() -> None:
    root = Path(__file__).resolve().parents[2] / "fixtures"
    directories = sorted(path for path in root.iterdir() if path.is_dir())

    fixtures = list_fixtures(root)

    assert [fixture.spec.id for fixture in fixtures] == [path.name for path in directories]
    for fixture, directory in zip(fixtures, directories, strict=True):
        assert load_fixture(directory) == fixture


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("id", ""),
        ("title", ""),
        ("summary", ""),
        ("vuln_class", "xxe"),
        ("expected_verdict", "ALL_CLEAR"),
        ("attack_plan", {}),
        ("smoke_requests", []),
        ("tenant_a_headers", {"Authorization": None}),
        ("tenant_a_headers", {"Authorization": ["fake-tenant-a-token"]}),
        ("tenant_b_headers", {"Authorization": {"token": "fake-tenant-b-token"}}),
        ("unexpected_field", "nope"),
    ],
)
def test_an_invalid_fixture_spec_is_rejected(key: str, value: object, tmp_path: Path) -> None:
    spec = _fixture_yaml()
    spec[key] = value
    directory = _write_fixture(tmp_path, spec=spec)

    with pytest.raises(FixtureError):
        load_fixture(directory)


@pytest.mark.parametrize(
    "raw_yaml",
    [
        "id: [unclosed\n",
        "- not a mapping\n",
        "",
    ],
)
def test_unparseable_or_empty_fixture_yaml_is_rejected(raw_yaml: str, tmp_path: Path) -> None:
    directory = _write_fixture(tmp_path, raw_yaml=raw_yaml)

    with pytest.raises(FixtureError):
        load_fixture(directory)


def test_an_attack_without_a_canary_type_is_rejected(tmp_path: Path) -> None:
    spec = _fixture_yaml()
    attacks = spec["attack_plan"]
    assert isinstance(attacks, dict)
    attack = attacks["attacks"]
    assert isinstance(attack, list)
    del attack[0]["target_canary_type"]
    directory = _write_fixture(tmp_path, spec=spec)

    with pytest.raises(FixtureError):
        load_fixture(directory)


def test_a_fixture_without_app_py_is_rejected(tmp_path: Path) -> None:
    directory = _write_fixture(tmp_path)
    (directory / "app.py").unlink()

    with pytest.raises(FixtureError, match=r"app\.py"):
        load_fixture(directory)


def test_a_fixture_whose_id_differs_from_its_directory_is_rejected(tmp_path: Path) -> None:
    _write_fixture(tmp_path, "idor-invoice", spec=_fixture_yaml("idor-documents"))

    with pytest.raises(FixtureError, match="idor-documents"):
        load_fixture(tmp_path / "idor-invoice")


def test_two_directories_with_the_same_id_are_rejected(tmp_path: Path) -> None:
    _write_fixture(tmp_path, "first")
    _write_fixture(tmp_path, "second", spec=_fixture_yaml("first"))

    with pytest.raises(FixtureError, match="first"):
        list_fixtures(tmp_path)


def test_a_validation_error_never_quotes_the_token(tmp_path: Path) -> None:
    spec = _fixture_yaml()
    spec["tenant_a_headers"] = {"Authorization": TENANT_A_HEADERS["Authorization"], "X": None}
    directory = _write_fixture(tmp_path, spec=spec)

    with pytest.raises(FixtureError) as error:
        load_fixture(directory)

    assert "fake-tenant-a-token" not in str(error.value)


def test_fixture_spec_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError, match="extra"):
        FixtureSpec.model_validate({**_fixture_yaml(), "trusted": True})


# --- where the default fixtures directory lives -------------------------------


def test_default_fixtures_dir_falls_back_to_the_sibling_of_the_venv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The Docker image installs the wheel non-editable, so the package sits in
    # site-packages and the fixtures are copied next to the virtualenv.
    root = tmp_path / "app"
    package = root / ".venv" / "lib" / "python3.12" / "site-packages" / "raksa_core"
    package.mkdir(parents=True)
    module = package / "fixtures.py"
    module.write_text("", encoding="utf-8")
    (root / "fixtures").mkdir()
    monkeypatch.setattr(fixtures_module, "__file__", str(module))
    monkeypatch.setattr(sys, "prefix", str(root / ".venv"))

    assert fixtures_module._default_fixtures_dir() == root / "fixtures"


def test_default_fixtures_dir_prefers_the_checkout_next_to_the_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = tmp_path / "raksa_core"
    package.mkdir()
    module = package / "fixtures.py"
    module.write_text("", encoding="utf-8")
    (tmp_path / "fixtures").mkdir()
    monkeypatch.setattr(fixtures_module, "__file__", str(module))
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "elsewhere" / ".venv"))

    assert fixtures_module._default_fixtures_dir() == tmp_path / "fixtures"
