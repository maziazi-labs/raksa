"""The recorded answers the web tests use must match the live API contract.

Every file under `web/src/test/responses/` is written by
`scripts/record_responses.py` from a live `scripts/dev_api.py` scan. These tests
reject a stale recording: a field that moved, a verdict that no longer exists,
a missing provenance line, or a secret that leaked into a response.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from api.scans import contains_secret_material
from raksa_core.schemas import ScanResponse

RESPONSES_DIR = Path(__file__).resolve().parents[3] / "web" / "src" / "test" / "responses"
EXPECTED_STATES = frozenset(
    {"patched", "patch-rejected", "no-sandbox", "budget-used-up", "host-busy"}
)
CANARY_VALUE = re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")
COMMIT = re.compile(r"[0-9a-f]{40}")


def recorded_files() -> list[Path]:
    return sorted(RESPONSES_DIR.glob("*.json"))


def recorded_document(path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def load_recorded(path: Path) -> ScanResponse:
    document = recorded_document(path)
    commit = document.get("commit")
    command = document.get("command")
    assert isinstance(commit, str) and COMMIT.fullmatch(commit), f"{path.name} has no commit"
    assert isinstance(command, str) and command.startswith(
        "uv run python scripts/record_responses.py"
    ), f"{path.name} has no command"
    return ScanResponse.model_validate(document["response"])


def test_every_ui_state_has_a_recorded_response() -> None:
    assert {path.stem for path in recorded_files()} == EXPECTED_STATES


@pytest.mark.parametrize("path", recorded_files(), ids=lambda path: path.stem)
def test_every_recorded_response_matches_the_scan_contract(path: Path) -> None:
    scan = load_recorded(path)

    assert scan.status in {"COMPLETED", "FAILED"}


def test_each_recorded_response_is_the_state_it_names() -> None:
    scans = {path.stem: load_recorded(path) for path in recorded_files()}

    patched = scans["patched"]
    assert patched.verdict == "PATCHED_VERIFIED"
    assert patched.status == "COMPLETED"
    assert patched.execution_mode == "LIVE_DOCKER_SANDBOX"
    assert [trace.status for trace in patched.stages] == ["COMPLETED"] * 5
    assert patched.oracle_result is not None
    assert patched.oracle_result.exploit_blocked

    rejected = scans["patch-rejected"]
    assert rejected.verdict == "NEEDS_HUMAN_REVIEW"
    assert rejected.status == "COMPLETED"
    assert rejected.execution_mode == "LIVE_DOCKER_SANDBOX"
    assert rejected.oracle_result is not None
    assert rejected.oracle_result.canary_leaked

    no_sandbox = scans["no-sandbox"]
    assert no_sandbox.verdict == "ERROR_DEGRADED"
    assert no_sandbox.degraded_reason == "SANDBOX_UNAVAILABLE"
    assert no_sandbox.execution_mode == "DEGRADED_STATIC_ONLY"

    budget = scans["budget-used-up"]
    assert budget.status == "COMPLETED"
    assert budget.review_reason is not None
    assert budget.review_reason.startswith("replay:")
    assert "daily budget is used up" in budget.review_reason

    busy = scans["host-busy"]
    assert busy.status == "COMPLETED"
    assert busy.review_reason is not None
    assert busy.review_reason.startswith("replay:")
    assert "surge concurrency" in busy.review_reason


def _write_bad(tmp_path: Path, response: dict[str, Any]) -> Path:
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps(
            {
                "commit": "a" * 40,
                "command": "uv run python scripts/record_responses.py --state patched",
                "response": response,
            }
        ),
        encoding="utf-8",
    )
    return path


def test_a_recorded_file_with_an_unknown_verdict_fails_the_contract(tmp_path: Path) -> None:
    response = recorded_document(RESPONSES_DIR / "patched.json")["response"]
    response["verdict"] = "NOT_A_REAL_VERDICT"

    with pytest.raises(ValidationError):
        load_recorded(_write_bad(tmp_path, response))


def test_a_recorded_file_with_a_missing_field_fails_the_contract(tmp_path: Path) -> None:
    response = recorded_document(RESPONSES_DIR / "patched.json")["response"]
    del response["scan_id"]

    with pytest.raises(ValidationError):
        load_recorded(_write_bad(tmp_path, response))


def _environment_secrets() -> list[str]:
    return [
        value
        for name, value in os.environ.items()
        if value and len(value) >= 8 and re.search(r"(KEY|PASSWORD|SECRET|TOKEN)", name) is not None
    ]


@pytest.mark.parametrize("path", recorded_files(), ids=lambda path: path.stem)
def test_no_recorded_file_holds_a_canary_or_a_real_token(path: Path) -> None:
    text = path.read_text(encoding="utf-8")

    assert CANARY_VALUE.search(text) is None
    assert not contains_secret_material(text)
    for value in _environment_secrets():
        assert value not in text
