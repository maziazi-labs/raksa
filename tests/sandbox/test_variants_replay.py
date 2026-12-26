"""A patch that blocks only `;` is rejected on cmdi-ping by the variant replay.

Sandbox 1 runs the unpatched fixture and tells which variants capture the
canary. Sandbox 2 runs the patched fixture with new canary values and replays
those variants. The original payload is blocked there, so a verifier that
replayed only the original would call the patch a fix.

The Docker plumbing is the one of ``test_cmdi.py``. Docker is needed: the test
skips when no daemon answers.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

import pytest

from raksa_core.fixtures import load_fixture
from raksa_core.oracles import captured_canaries
from raksa_core.sandbox.base import CanarySet, ProbeResult
from raksa_core.schemas import HttpAttackSpec
from raksa_core.variants import build_variants
from tests.sandbox import test_cmdi
from tests.sandbox.test_cmdi import _probe, _sandbox, _wait_for_health, fixture_image  # noqa: F401

pytestmark = pytest.mark.sandbox

FIXTURE_ID = "cmdi-ping"
VULNERABLE_LINE = '    command = f"ping -c 1 -W 1 {host}"'
SEMICOLON_FILTER = '    if ";" in host:\n        return {"error": "blocked"}\n'


def _captures(
    container: str, canary_values: dict[str, str], attacks: list[HttpAttackSpec]
) -> list[bool]:
    """Send the attacks in one sandbox and tell which of them leaked its canary."""
    specs = [attack.model_dump(include=test_cmdi.REQUEST_FIELDS) for attack in attacks]
    canaries = CanarySet.model_validate({"values": canary_values})
    return [
        bool(captured_canaries([ProbeResult.model_validate(result)], canaries))
        for result in _probe(container, specs)
    ]


def test_a_patch_that_blocks_only_the_semicolon_is_rejected(
    fixture_image: str,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = load_fixture(test_cmdi.FIXTURES_DIR / FIXTURE_ID)
    attack = fixture.spec.attack_plan.attacks[0]
    variants = build_variants(attack)
    assert ";" not in "".join(v.query["host"] for v in variants), "the filter targets `;` only"

    with _sandbox(fixture, fixture_image) as (container, canary_values):
        _wait_for_health(container)
        captured_before = _captures(container, canary_values, [attack, *variants])
    assert captured_before[0], "the original attack must work before the patch"
    proven = [v for v, hit in zip(variants, captured_before[1:], strict=True) if hit]
    assert proven, "no variant captured the canary in sandbox 1"

    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=".raksa-variants-") as tmp:
        patched = Path(tmp, FIXTURE_ID)
        shutil.copytree(test_cmdi.FIXTURES_DIR / FIXTURE_ID, patched)
        app = patched / "app.py"
        source = app.read_text(encoding="utf-8")
        assert VULNERABLE_LINE in source
        app.write_text(
            source.replace(VULNERABLE_LINE, SEMICOLON_FILTER + VULNERABLE_LINE),
            encoding="utf-8",
        )
        monkeypatch.setattr(test_cmdi, "FIXTURES_DIR", Path(tmp))

        with _sandbox(fixture, fixture_image) as (container, canary_values):
            _wait_for_health(container)
            captured_after = _captures(container, canary_values, [attack, *proven])

    assert not captured_after[0], "the patch blocks the original payload"
    assert any(captured_after[1:]), "a variant still captures the canary: the patch is rejected"
