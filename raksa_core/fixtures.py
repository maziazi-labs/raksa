"""The fixture format and the loader shared by tests, benchmark, API and demo.

A fixture is a directory holding ``app.py`` (a small FastAPI application) and
``fixture.yaml`` (a `FixtureSpec`). Tokens in a fixture must be obviously fake,
so that the repository's secret scan stays quiet: use placeholders such as
``fake-tenant-a-token``, never a credential-shaped string.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, ValidationError, field_validator, model_validator

from raksa_core.loader import LoaderError, load_target
from raksa_core.schemas import (
    AttackPlan,
    Contract,
    HttpRequestSpec,
    TargetBundle,
    Verdict,
    VulnClass,
)

FIXTURE_FILENAME = "fixture.yaml"
APP_FILENAME = "app.py"


def _default_fixtures_dir() -> Path:
    """Find the fixtures next to the package in a checkout or next to the virtualenv in an image.

    The Docker image installs the wheel non-editable, so the package lives in
    site-packages and the fixtures are copied to `/app/fixtures` beside
    `/app/.venv`.
    """
    checkout = Path(__file__).resolve().parent.parent / "fixtures"
    if checkout.is_dir():
        return checkout
    installed = Path(sys.prefix).resolve().parent / "fixtures"
    return installed if installed.is_dir() else checkout


DEFAULT_FIXTURES_DIR = _default_fixtures_dir()


class FixtureError(Exception):
    """A fixture directory or its ``fixture.yaml`` could not be loaded."""


class FixtureSpec(Contract):
    """The validated content of ``fixture.yaml``."""

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    vuln_class: VulnClass | None
    expected_verdict: Verdict
    attack_plan: AttackPlan
    smoke_requests: list[HttpRequestSpec] = Field(min_length=1)
    tenant_a_headers: dict[str, str] = Field(default_factory=dict)
    tenant_b_headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("tenant_a_headers", "tenant_b_headers", mode="before")
    @classmethod
    def _stringify_headers(cls, value: Any) -> Any:
        """YAML turns unquoted values into numbers; null and nested values are rejected."""
        if not isinstance(value, dict):
            return value
        result: dict[str, str] = {}
        for key, item in value.items():
            if item is None:
                raise ValueError(f"{key} must not be null")
            if isinstance(item, (dict, list, set, tuple)):
                raise ValueError(f"{key} must be a scalar header value")
            result[str(key)] = "true" if item is True else "false" if item is False else str(item)
        return result

    @model_validator(mode="after")
    def _attack_plan_has_an_attack(self) -> FixtureSpec:
        if not self.attack_plan.attacks:
            raise ValueError("attack_plan.attacks must not be empty")
        return self


@dataclass(frozen=True)
class Fixture:
    """A validated fixture and the target bundle built from its directory."""

    spec: FixtureSpec
    bundle: TargetBundle


def load_fixture(path: Path | str) -> Fixture:
    """Validate one fixture directory and build its bundle with ``fixture_id``."""
    root = Path(path).resolve()
    if not root.is_dir():
        raise FixtureError(f"{root} is not a fixture directory")
    config_path = root / FIXTURE_FILENAME
    if not config_path.is_file():
        raise FixtureError(f"{config_path} is missing")
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise FixtureError(f"{config_path} cannot be read") from None
    try:
        raw = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise FixtureError(f"{config_path} is not valid YAML: {_yaml_problem(exc)}") from None
    if raw is None:
        raise FixtureError(f"{config_path} is empty")
    if not isinstance(raw, dict):
        raise FixtureError(f"{config_path} must hold a mapping, got {type(raw).__name__}")
    try:
        spec = FixtureSpec.model_validate(raw)
    except ValidationError as exc:
        # Pydantic quotes the rejected values, which may hold fixture tokens.
        problems = exc.errors(include_input=False, include_url=False, include_context=False)
        detail = "; ".join(
            f"{'.'.join(str(part) for part in problem['loc'])}: {problem['msg']}"
            for problem in problems
        )
        raise FixtureError(f"{config_path} is not a valid fixture: {detail}") from None
    if spec.id != root.name:
        raise FixtureError(f"{config_path} declares id {spec.id!r}, expected {root.name!r}")
    if not (root / APP_FILENAME).is_file():
        raise FixtureError(f"{root / APP_FILENAME} is missing")
    try:
        bundle = load_target(root)
    except LoaderError as exc:
        raise FixtureError(str(exc)) from None
    if bundle.entry_file != APP_FILENAME:
        raise FixtureError(f"the entry file of fixture {spec.id!r} must be {APP_FILENAME!r}")
    # fixture.yaml carries expected_verdict and the attack plan: never part of the source bundle.
    files = {name: content for name, content in bundle.files.items() if name != FIXTURE_FILENAME}
    bundle = bundle.model_copy(update={"files": files, "fixture_id": spec.id})
    return Fixture(spec=spec, bundle=bundle)


def list_fixtures(root: Path | str = DEFAULT_FIXTURES_DIR) -> list[Fixture]:
    """Load every fixture directory under ``root``, sorted by directory name."""
    base = Path(root)
    if not base.is_dir():
        raise FixtureError(f"{base} is not a directory")
    directories = sorted(
        path
        for path in base.iterdir()
        if path.is_dir() and not path.name.startswith(".") and path.name != "__pycache__"
    )
    fixtures: list[Fixture] = []
    seen: set[str] = set()
    for directory in directories:
        fixture = load_fixture(directory)
        if fixture.spec.id in seen:
            raise FixtureError(f"duplicate fixture id {fixture.spec.id!r} under {base}")
        seen.add(fixture.spec.id)
        fixtures.append(fixture)
    return fixtures


def _yaml_problem(error: yaml.YAMLError) -> str:
    """The safe part of a YAML error: only the problem and its position."""
    problem = getattr(error, "problem", None) or type(error).__name__
    mark = getattr(error, "problem_mark", None)
    if mark is None:
        return str(problem)
    return f"{problem} (line {mark.line + 1}, column {mark.column + 1})"
