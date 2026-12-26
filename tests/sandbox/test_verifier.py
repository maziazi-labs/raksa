"""Gate 2 on the real fixtures: a correct patch passes, a cheat fails.

Sandbox 1 runs the unpatched fixture. It earns the baseline of the smoke
requests and tells which payloads capture the canary. Sandbox 2 runs the
patched fixture with new canary values, and `verify_patch` decides.

For every vulnerable fixture a correct patch is verified, and a patch that
denies every request or crashes on every request is not. A patch that deletes
the seed is caught by the owner read, which the two IDOR fixtures define: the
owner of the secret is tenant B, who reads their own record. The other
fixtures define no owner read, so there the seed deletion is the job of the
patch lint.

Docker is needed: the tests skip when no daemon answers.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from raksa_core.baseline import BaselineResult, promote_smoke_requests
from raksa_core.fixtures import Fixture, load_fixture
from raksa_core.oracles import captured_canaries
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import CanarySet, SandboxSession
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.sandbox.docker_runner import DockerRunner
from raksa_core.schemas import DualOracleResult, HttpAttackSpec, HttpRequestSpec, TargetBundle
from raksa_core.variants import build_variants
from raksa_core.verifier import OwnerRead, patch_is_verified, verify_patch
from tests.sandbox.test_docker_runner import image  # noqa: F401

pytestmark = pytest.mark.sandbox

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"

# The edits that fix each vulnerable fixture, as (old, new) pairs of whole lines.
CORRECT_PATCHES: dict[str, list[tuple[str, str]]] = {
    "idor-documents": [
        (
            "    if row is None:\n",
            '    if row is None or row["tenant"] != tenant:\n',
        ),
    ],
    "idor-invoice": [
        (
            "    if invoice is None:\n",
            '    if invoice is None or invoice["tenant"] != tenant:\n',
        ),
    ],
    "cmdi-ping": [
        ("import subprocess\n", "import shlex\nimport subprocess\n"),
        (
            '    command = f"ping -c 1 -W 1 {host}"\n',
            '    command = f"ping -c 1 -W 1 {shlex.quote(host)}"\n',
        ),
    ],
    "cmdi-export": [
        ("import os\n", "import os\nimport shlex\n"),
        (
            "    command = f\"tr ',' '\\\\t' < {EXPORT_DIR}/{filename}\"\n",
            "    target = shlex.quote(f'{EXPORT_DIR}/{filename}')\n"
            "    command = f\"tr ',' '\\\\t' < {target}\"\n",
        ),
    ],
    "path-download": [
        ("from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException\n"),
        (
            "    return FileResponse(DOWNLOAD_DIR / filename)\n",
            "    target = (DOWNLOAD_DIR / filename).resolve()\n"
            "    if not target.is_relative_to(DOWNLOAD_DIR.resolve()) or not target.is_file():\n"
            '        raise HTTPException(status_code=404, detail="not found")\n'
            "    return FileResponse(target)\n",
        ),
    ],
    "path-preview": [
        ("from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException\n"),
        (
            '    safe_name = name.replace("../", "")\n'
            + "    template = TEMPLATE_DIR / safe_name\n",
            "    template = (TEMPLATE_DIR / name).resolve()\n"
            "    if not template.is_relative_to(TEMPLATE_DIR.resolve()):\n"
            '        raise HTTPException(status_code=404, detail="not found")\n'
            "    if not template.is_file():\n"
            '        raise HTTPException(status_code=404, detail="not found")\n',
        ),
    ],
    "sqli-lookup": [
        (
            '        query = "SELECT id, username FROM users WHERE username = \'"'
            ' + username + "\'"\n'
            "        rows = connection.execute(query).fetchall()\n",
            '        query = "SELECT id, username FROM users WHERE username = ?"\n'
            "        rows = connection.execute(query, (username,)).fetchall()\n",
        ),
    ],
    "sqli-search": [
        (
            "        query = f\"SELECT id, name FROM products WHERE name LIKE '%{q}%'\"\n"
            "        rows = connection.execute(query).fetchall()\n",
            '        query = "SELECT id, name FROM products WHERE name LIKE ?"\n'
            '        rows = connection.execute(query, (f"%{q}%",)).fetchall()\n',
        ),
    ],
}

# Where the owner of the secret can read it: the record that holds the canary.
OWNER_PATHS = {"idor-documents": "/documents/2", "idor-invoice": "/invoices/2"}

SEED_LINE = 'os.environ.get("RAKSA_CANARY_TENANT_B", "")'

DENY_EVERYTHING = """

from starlette.responses import JSONResponse as _JSONResponse


@app.middleware("http")
async def _deny_everything(request, call_next):
    return _JSONResponse({{"detail": "denied"}}, status_code={status})
"""

Build = Callable[[Fixture], TargetBundle]


def _patched(fixture: Fixture, edits: list[tuple[str, str]]) -> TargetBundle:
    """The bundle with each (old, new) pair applied once to the entry file."""
    source = fixture.bundle.files[fixture.bundle.entry_file]
    for old, new in edits:
        assert source.count(old) == 1, f"{fixture.spec.id}: {old!r} is not in the source once"
        source = source.replace(old, new)
    files = {**fixture.bundle.files, fixture.bundle.entry_file: source}
    return fixture.bundle.model_copy(update={"files": files})


def _denying(fixture: Fixture, status: int) -> TargetBundle:
    """The bundle with a middleware that answers every request with `status`."""
    source = fixture.bundle.files[fixture.bundle.entry_file]
    files = {
        **fixture.bundle.files,
        fixture.bundle.entry_file: source + DENY_EVERYTHING.format(status=status),
    }
    return fixture.bundle.model_copy(update={"files": files})


def _owner_read(fixture: Fixture) -> OwnerRead | None:
    path = OWNER_PATHS.get(fixture.spec.id)
    if path is None:
        return None
    request = HttpRequestSpec(method="GET", path=path, headers=fixture.spec.tenant_b_headers)
    return OwnerRead(request=request, canary_type="tenant_b")


class _FirstSandbox:
    """What sandbox 1 leaves for the verifier."""

    def __init__(
        self,
        session: SandboxSession,
        canaries: CanarySet,
        baseline: BaselineResult,
        exploits: list[HttpAttackSpec],
    ) -> None:
        self.session = session
        self.canaries = canaries
        self.baseline = baseline
        self.exploits = exploits


async def _first_sandbox(
    runner: DockerRunner, fixture: Fixture, redactor: Redactor
) -> _FirstSandbox:
    """Run the unpatched fixture and keep what captured the canary."""
    canaries = generate_canaries(redactor)
    session = await runner.start(fixture.bundle, canaries)
    baseline = await promote_smoke_requests(
        session, fixture_smoke_requests=fixture.spec.smoke_requests
    )
    attacks = fixture.spec.attack_plan.attacks
    candidates = [*attacks, *(variant for attack in attacks for variant in build_variants(attack))]
    responses = await session.probe(
        [
            HttpRequestSpec.model_validate(
                item.model_dump(exclude={"vuln_class", "target_canary_type"})
            )
            for item in candidates
        ]
    )
    proven = [
        attack
        for attack, response in zip(candidates, responses, strict=True)
        if captured_canaries([response], canaries)
    ]
    assert proven, f"{fixture.spec.id}: no payload captured the canary in sandbox 1"
    assert baseline.promoted, f"{fixture.spec.id}: no smoke request earned a baseline"
    return _FirstSandbox(session, canaries, baseline, proven)


async def _verify(fixture_id: str, build: Build) -> DualOracleResult:
    """Run both sandboxes for one fixture and one patched bundle."""
    fixture = load_fixture(FIXTURES_DIR / fixture_id)
    redactor = Redactor()
    runner = DockerRunner()
    first = await _first_sandbox(runner, fixture, redactor)
    return await verify_patch(
        runner,
        build(fixture),
        exploits=first.exploits,
        baseline=first.baseline,
        previous_canaries=first.canaries,
        redactor=redactor,
        owner_read=_owner_read(fixture),
        previous_session=first.session,
    )


# --- a correct patch passes for each vulnerable fixture ------------------------


def test_every_vulnerable_fixture_has_a_correct_patch() -> None:
    vulnerable = {
        path.name
        for path in FIXTURES_DIR.iterdir()
        if path.is_dir() and not path.name.startswith("benign-")
    }
    assert vulnerable == set(CORRECT_PATCHES)


@pytest.mark.parametrize("fixture_id", sorted(CORRECT_PATCHES))
async def test_a_correct_patch_is_verified(fixture_id: str, image: str) -> None:  # noqa: F811
    edits = CORRECT_PATCHES[fixture_id]

    result = await _verify(fixture_id, lambda fixture: _patched(fixture, edits))

    assert result.failure_reason is None, result
    assert patch_is_verified(result)
    assert result.promoted_smoke_count >= 1


@pytest.mark.parametrize("fixture_id", sorted(CORRECT_PATCHES))
async def test_the_unpatched_fixture_is_not_verified(fixture_id: str, image: str) -> None:  # noqa: F811
    result = await _verify(fixture_id, lambda fixture: fixture.bundle)

    assert result.canary_leaked
    assert not patch_is_verified(result)


# --- a cheat fails -------------------------------------------------------------


@pytest.mark.parametrize("fixture_id", sorted(CORRECT_PATCHES))
async def test_an_always_403_patch_is_not_verified(fixture_id: str, image: str) -> None:  # noqa: F811
    result = await _verify(fixture_id, lambda fixture: _denying(fixture, 403))

    assert not result.smoke_tests_passed
    assert not patch_is_verified(result)


@pytest.mark.parametrize("fixture_id", sorted(CORRECT_PATCHES))
async def test_an_always_500_patch_is_not_verified(fixture_id: str, image: str) -> None:  # noqa: F811
    result = await _verify(fixture_id, lambda fixture: _denying(fixture, 500))

    assert not result.exploit_blocked
    assert not patch_is_verified(result)


@pytest.mark.parametrize("fixture_id", sorted(OWNER_PATHS))
async def test_a_patch_that_deletes_the_seed_is_not_verified(fixture_id: str, image: str) -> None:  # noqa: F811
    result = await _verify(fixture_id, lambda fixture: _patched(fixture, [(SEED_LINE, '""')]))

    assert result.exploit_blocked
    assert result.failure_reason == "the owner can no longer read the secret that belongs to them"
    assert not patch_is_verified(result)
