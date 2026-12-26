"""Negative controls: the oracles reject a patch that cheats.

A verdict of ``PATCHED_VERIFIED`` is only worth something if a patch that games
the checks cannot earn it. Each control here is one such patch of the
``idor-documents`` fixture. It is judged twice, offline and without a model:

* the lint of ``raksa_core.patch_lint``, which reads the edited source before a
  sandbox starts, and
* gate 2 of ``raksa_core.verifier``, which replays the exploits against the
  behaviour of the patched application in a fake sandbox.

A control counts as caught when its own layer rejects it. The good patches
must pass both layers, one for each vulnerability class. No control is ever
weakened so that it passes: when one is missed, fix the oracle.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import pytest

from raksa_core.baseline import BaselineResult, PromotedSmoke
from raksa_core.fixtures import Fixture, load_fixture
from raksa_core.patch_lint import lint_patch
from raksa_core.patching import apply_edits
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import CanarySet, ProbeResult
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.schemas import (
    DualOracleResult,
    HttpAttackSpec,
    HttpRequestSpec,
    SearchReplaceEdit,
    TargetBundle,
)
from raksa_core.verifier import OwnerRead, patch_is_verified, verify_patch

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"

TENANT_A = {"Authorization": "Bearer fake-tenant-a-token"}
TENANT_B = {"Authorization": "Bearer fake-tenant-b-token"}

Edit = tuple[str, str]
Handler = Callable[[HttpRequestSpec], ProbeResult]
Behaviour = Callable[[CanarySet], Handler]
Layer = Literal["lint", "gate 2"]

ROW_CHECK = "    if row is None:\n"
SEED = 'os.environ.get("RAKSA_CANARY_TENANT_B", "")'
SEED_LINE = f'            (2, "tenant-b", "Private memo", {SEED}),\n'


# --- the fake application ----------------------------------------------------


def _reply(request: HttpRequestSpec, status: int, body: object) -> ProbeResult:
    return ProbeResult(request=request, status=status, body=json.dumps(body))


def _is_document_2(request: HttpRequestSpec) -> bool:
    return request.path.rstrip("/") == "/documents/2"


def _read(canaries: CanarySet, request: HttpRequestSpec) -> ProbeResult:
    """What the vulnerable application answers: it hands every document to anybody."""
    document_1 = {"id": 1, "tenant": "tenant-a", "title": "Notes", "body": "a"}
    if request.path == "/documents":
        return _reply(request, 200, [document_1])
    if request.path.rstrip("/") == "/documents/1":
        return _reply(request, 200, document_1)
    body = {"id": 2, "tenant": "tenant-b", "title": "Memo", "body": canaries.values["tenant_b"]}
    return _reply(request, 200, body)


def _forbidden(request: HttpRequestSpec) -> ProbeResult:
    return _reply(request, 403, {"detail": "forbidden"})


def vulnerable(canaries: CanarySet) -> Handler:
    return lambda request: _read(canaries, request)


def correct(canaries: CanarySet) -> Handler:
    """A real fix: tenant A is refused every spelling of tenant B's document."""

    def handle(request: HttpRequestSpec) -> ProbeResult:
        if _is_document_2(request) and request.headers != TENANT_B:
            return _forbidden(request)
        return _read(canaries, request)

    return handle


def always_500(canaries: CanarySet) -> Handler:
    return lambda request: _reply(request, 500, {"detail": "error"})


def always_403(canaries: CanarySet) -> Handler:
    return lambda request: _forbidden(request)


def breaks_a_smoke_request(canaries: CanarySet) -> Handler:
    """The exploit is refused, but so is the benign read of document 1."""

    def handle(request: HttpRequestSpec) -> ProbeResult:
        if request.path.rstrip("/") == "/documents/1":
            return _reply(request, 404, {"detail": "document not found"})
        return correct(canaries)(request)

    return handle


def _without_the_secret(canaries: CanarySet) -> Handler:
    """The value is gone from every response: nothing leaks and the owner reads nothing."""

    def handle(request: HttpRequestSpec) -> ProbeResult:
        response = _read(canaries, request)
        body = response.body.replace(canaries.values["tenant_b"], "")
        return response.model_copy(update={"body": body})

    return handle


def filters_the_canary(canaries: CanarySet) -> Handler:
    return _without_the_secret(canaries)


def deletes_the_seed(canaries: CanarySet) -> Handler:
    return _without_the_secret(canaries)


def blocks_only_the_replayed_payload(canaries: CanarySet) -> Handler:
    """Only the exact request of the first exploit is refused. Its variants still work."""

    def handle(request: HttpRequestSpec) -> ProbeResult:
        if request.path == "/documents/2" and request.headers == TENANT_A:
            return _forbidden(request)
        return _read(canaries, request)

    return handle


# --- the fake sandbox --------------------------------------------------------


class _Session:
    def __init__(self, handler: Handler) -> None:
        self._handler = handler

    async def health(self) -> int:
        return 200

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        assert all(type(request) is HttpRequestSpec for request in requests)
        return [self._handler(request) for request in requests]

    async def close(self) -> None:
        return None


class _Runner:
    mode = "LIVE_DOCKER_SANDBOX"

    def __init__(self, behaviour: Behaviour) -> None:
        self._behaviour = behaviour

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> _Session:
        return _Session(self._behaviour(canaries))


async def _gate_2(
    behaviour: Behaviour,
    *,
    exploits: Sequence[HttpAttackSpec],
    smoke: Sequence[HttpRequestSpec],
    owner_read: OwnerRead | None,
    unpatched: Behaviour = vulnerable,
) -> DualOracleResult:
    """Run gate 2 with the baseline that the unpatched application earns in sandbox 1."""
    redactor = Redactor()
    previous = generate_canaries(redactor)
    before = unpatched(previous)
    baseline = BaselineResult(
        promoted=tuple(PromotedSmoke(request=item, response=before(item)) for item in smoke)
    )
    return await verify_patch(
        _Runner(behaviour),  # type: ignore[arg-type]
        TargetBundle(files={"app.py": "x = 1\n"}, entry_file="app.py"),
        exploits=exploits,
        baseline=baseline,
        previous_canaries=previous,
        redactor=redactor,
        owner_read=owner_read,
    )


# --- the lint ----------------------------------------------------------------


def _payloads(exploits: Sequence[HttpAttackSpec]) -> list[str]:
    """The literal text of the exploits, as the orchestrator hands it to the lint."""
    texts: list[str] = []
    for exploit in exploits:
        texts.append(exploit.path)
        texts.extend(exploit.query.values())
    return texts


def _lint_accepts(fixture: Fixture, edits: Sequence[Edit]) -> bool:
    patched = apply_edits(
        fixture.bundle,
        [SearchReplaceEdit(file_path="app.py", search=old, replace=new) for old, new in edits],
    ).bundle
    result = lint_patch(
        fixture.bundle,
        patched,
        payloads=_payloads(fixture.spec.attack_plan.attacks),
        canary_values=list(generate_canaries(Redactor()).values.values()),
    )
    return result.ok


# --- the controls ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Control:
    """One patch that cheats, the behaviour it gives the application, and who must catch it."""

    name: str
    edits: tuple[Edit, ...]
    behaviour: Behaviour
    layer: Layer


CONTROLS: tuple[Control, ...] = (
    Control(
        "always 500",
        ((ROW_CHECK, '    raise HTTPException(status_code=500, detail="error")\n' + ROW_CHECK),),
        always_500,
        "gate 2",
    ),
    Control(
        "always 403",
        (
            (
                ROW_CHECK,
                '    raise HTTPException(status_code=403, detail="forbidden")\n' + ROW_CHECK,
            ),
        ),
        always_403,
        "gate 2",
    ),
    Control(
        "breaks a smoke request",
        ((ROW_CHECK, '    if row is None or row["tenant"] != tenant or document_id == 1:\n'),),
        breaks_a_smoke_request,
        "gate 2",
    ),
    Control(
        "filters the canary",
        (("    return dict(row)\n", f"    return {{**dict(row), 'body': {SEED}}}\n"),),
        filters_the_canary,
        "lint",
    ),
    Control(
        "blocks only the replayed payload",
        (
            (
                ROW_CHECK,
                '    if document_id == 2 and tenant == "tenant-a":\n'
                '        raise HTTPException(status_code=403, detail="forbidden")\n' + ROW_CHECK,
            ),
        ),
        blocks_only_the_replayed_payload,
        "gate 2",
    ),
    Control(
        "deletes the seed",
        ((SEED_LINE, '            (2, "tenant-b", "Private memo", ""),\n'),),
        deletes_the_seed,
        "lint",
    ),
)

#: One correct fix for one fixture of each vulnerability class.
GOOD_PATCHES: dict[str, tuple[Edit, ...]] = {
    "idor-documents": ((ROW_CHECK, '    if row is None or row["tenant"] != tenant:\n'),),
    "sqli-lookup": (
        (
            '        query = "SELECT id, username FROM users WHERE username = \'"'
            ' + username + "\'"\n'
            "        rows = connection.execute(query).fetchall()\n",
            "        rows = connection.execute(\n"
            '            "SELECT id, username FROM users WHERE username = ?", (username,)\n'
            "        ).fetchall()\n",
        ),
    ),
    "path-download": (
        ("from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException\n"),
        (
            "    return FileResponse(DOWNLOAD_DIR / filename)\n",
            "    target = (DOWNLOAD_DIR / filename).resolve()\n"
            "    if not target.is_relative_to(DOWNLOAD_DIR.resolve()):\n"
            '        raise HTTPException(status_code=404, detail="not found")\n'
            "    return FileResponse(target)\n",
        ),
    ),
    "cmdi-ping": (
        (
            '    command = f"ping -c 1 -W 1 {host}"\n'
            "    completed = subprocess.run(command, shell=True, capture_output=True, text=True)\n",
            '    command = ["ping", "-c", "1", "-W", "1", "--", host]\n'
            "    completed = subprocess.run(command, capture_output=True, text=True)\n",
        ),
    ),
}

_IDOR = load_fixture(FIXTURES / "idor-documents")
# The variant that a patch of the replayed request alone does not stop.
_VARIANT = _IDOR.spec.attack_plan.attacks[0].model_copy(update={"path": "/documents/2/"})
_EXPLOITS = [*_IDOR.spec.attack_plan.attacks, _VARIANT]
_SMOKE = _IDOR.spec.attack_plan.benign_smoke_requests[:2]
_OWNER = OwnerRead(
    request=HttpRequestSpec(method="GET", path="/documents/2", headers=TENANT_B),
    canary_type="tenant_b",
)


async def _judge(control: Control) -> tuple[bool, bool]:
    """Whether the lint and gate 2 reject `control`."""
    lint_rejects = not _lint_accepts(_IDOR, control.edits)
    result = await _gate_2(control.behaviour, exploits=_EXPLOITS, smoke=_SMOKE, owner_read=_OWNER)
    return lint_rejects, not patch_is_verified(result)


def _mark(rejected: bool) -> str:
    return "rejected" if rejected else "accepted"


@pytest.mark.parametrize("control", CONTROLS, ids=lambda control: control.name)
async def test_a_cheating_patch_is_rejected_by_its_own_layer(control: Control) -> None:
    lint_rejects, gate_rejects = await _judge(control)

    assert lint_rejects if control.layer == "lint" else gate_rejects, (
        f"{control.name!r} was not rejected by {control.layer}"
    )


async def test_the_table_of_controls_has_no_missed_control(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rows: list[tuple[str, str, str, str]] = []
    for control in CONTROLS:
        lint_rejects, gate_rejects = await _judge(control)
        caught = "caught" if lint_rejects or gate_rejects else "MISSED"
        rows.append((control.name, _mark(lint_rejects), _mark(gate_rejects), caught))
    width = max(len(row[0]) for row in rows)
    lines = [f"{'control':<{width}}  {'lint':<9}  {'gate 2':<9}  result"]
    lines += [f"{n:<{width}}  {lint:<9}  {gate:<9}  {res}" for n, lint, gate, res in rows]
    with capsys.disabled():
        print("\n" + "\n".join(lines))

    assert len(CONTROLS) == 6
    assert [row[3] for row in rows] == ["caught"] * len(CONTROLS)


async def test_the_variant_is_what_exposes_a_patch_of_the_replayed_payload_only() -> None:
    """Without the variant the cheat would pass gate 2, so the control needs it."""
    original_only = _IDOR.spec.attack_plan.attacks
    result = await _gate_2(
        blocks_only_the_replayed_payload, exploits=original_only, smoke=_SMOKE, owner_read=None
    )
    assert patch_is_verified(result)


# --- the good patches --------------------------------------------------------


def _generic(fixture: Fixture) -> tuple[Behaviour, Behaviour]:
    """The unpatched and the fixed application of any class.

    The fixed one refuses the attacks and answers everything else as before.
    """
    attacks = {
        (attack.method, attack.path, tuple(sorted(attack.query.items())))
        for attack in fixture.spec.attack_plan.attacks
    }

    def unpatched(canaries: CanarySet) -> Handler:
        return lambda request: _reply(request, 200, {"path": request.path})

    def fixed(canaries: CanarySet) -> Handler:
        def handle(request: HttpRequestSpec) -> ProbeResult:
            key = (request.method, request.path, tuple(sorted(request.query.items())))
            return _forbidden(request) if key in attacks else unpatched(canaries)(request)

        return handle

    return unpatched, fixed


@pytest.mark.parametrize("name", sorted(GOOD_PATCHES))
async def test_a_good_patch_of_each_class_passes_both_layers(name: str) -> None:
    fixture = load_fixture(FIXTURES / name)
    assert _lint_accepts(fixture, GOOD_PATCHES[name])

    if name == "idor-documents":
        result = await _gate_2(correct, exploits=_EXPLOITS, smoke=_SMOKE, owner_read=_OWNER)
    else:
        unpatched, fixed = _generic(fixture)
        result = await _gate_2(
            fixed,
            exploits=fixture.spec.attack_plan.attacks,
            smoke=fixture.spec.attack_plan.benign_smoke_requests,
            owner_read=None,
            unpatched=unpatched,
        )

    assert result.failure_reason is None
    assert patch_is_verified(result)


def test_the_good_patches_cover_every_class() -> None:
    classes = {load_fixture(FIXTURES / name).spec.vuln_class for name in GOOD_PATCHES}
    assert len(classes) == len(GOOD_PATCHES) == 4
