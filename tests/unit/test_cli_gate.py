"""Tests for `raksa gate`.

The pipeline itself has tests of its own. These tests replace it with a function that
returns a prepared `ScanResponse`, and check what the command does around it: the exit
code, what goes to stdout and stderr, the report and `--apply`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raksa_cli import main
from raksa_cli.main import app
from raksa_core.schemas import (
    DualOracleResult,
    ImpactCard,
    ScanResponse,
    SinkInfo,
    Verdict,
)
from raksa_core.settings import Settings

runner = CliRunner()

requires_git = pytest.mark.skipif(
    shutil.which("git") is None,
    reason="git is not installed in the CI image",
)

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "idor-invoice"
SOURCE = "from fastapi import FastAPI\n\napp = FastAPI()\n"
DIFF = (
    "--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,4 @@\n"
    " from fastapi import FastAPI\n \n app = FastAPI()\n+# patched\n"
)
CARD = ImpactCard(
    risk_plain_english="Tenant A reads the invoice of tenant B.",
    sandbox_proof_summary="The request returned the secret of tenant B.",
    why_fix_is_safe="The patch checks the owner.",
)
ORACLE = DualOracleResult(
    boot_ok=True,
    health_status=200,
    exploit_blocked=True,
    canary_leaked=False,
    smoke_tests_passed=True,
    promoted_smoke_count=2,
)


def scan_for(verdict: Verdict | None, **extra: object) -> ScanResponse:
    """A valid response for one verdict."""
    fields: dict[str, object] = {"scan_id": "scan-1", "status": "COMPLETED", "verdict": verdict}
    if verdict == "PATCHED_VERIFIED":
        fields |= {"unified_diff": DIFF, "oracle_result": ORACLE, "impact_card": CARD}
    if verdict == "NEEDS_HUMAN_REVIEW":
        fields["review_reason"] = "no patch passed"
    if verdict == "ERROR_DEGRADED":
        fields |= {
            "degraded_reason": "SANDBOX_UNAVAILABLE",
            "execution_mode": "DEGRADED_STATIC_ONLY",
        }
    return ScanResponse.model_validate(fields | extra)


class Gate:
    """A stand-in for the pipeline that records how it was called."""

    def __init__(self, response: ScanResponse) -> None:
        self.response = response
        self.calls: list[tuple[main._Request, bool]] = []

    async def __call__(self, request: main._Request, *, patch: bool) -> ScanResponse:
        self.calls.append((request, patch))
        return self.response


def fake(monkeypatch: pytest.MonkeyPatch, response: ScanResponse) -> Gate:
    gate = Gate(response)
    monkeypatch.setattr(main, "_run_gate", gate)
    return gate


@pytest.fixture
def target(tmp_path: Path) -> Path:
    path = tmp_path / "app.py"
    path.write_text(SOURCE)
    return path


@pytest.mark.parametrize(
    ("verdict", "code", "headline"),
    [
        ("PASS_NO_EXPLOIT_CONFIRMED", 0, "PASS: no exploit"),
        ("BLOCKED_EXPLOIT_CONFIRMED", 1, "BLOCKED"),
        ("PATCHED_VERIFIED", 1, "PATCHED_VERIFIED"),
        ("NEEDS_HUMAN_REVIEW", 1, "NEEDS_HUMAN_REVIEW"),
        ("ERROR_DEGRADED", 2, "ERROR_DEGRADED"),
    ],
)
def test_every_verdict_has_its_exit_code(
    monkeypatch: pytest.MonkeyPatch, target: Path, verdict: Verdict, code: int, headline: str
) -> None:
    fake(monkeypatch, scan_for(verdict))

    result = runner.invoke(app, ["gate", str(target)])

    assert result.exit_code == code
    assert headline in result.stdout


def test_a_verified_patch_is_printed_and_still_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = fake(monkeypatch, scan_for("PATCHED_VERIFIED"))

    result = runner.invoke(app, ["gate", str(FIXTURE)])

    assert result.exit_code == 1
    assert "+# patched" in result.stdout
    assert "exploit blocked=True" in result.stdout
    request, _ = gate.calls[0]
    assert request.bundle.fixture_id == "idor-invoice"
    assert request.credentials == {"Authorization": "Bearer fake-tenant-a-token"}
    assert len(request.smoke_requests) == 2
    assert request.owner_read is not None
    assert request.owner_read.request.headers == {"Authorization": "Bearer fake-tenant-b-token"}
    assert request.owner_read.canary_type == "tenant_b"


def test_fail_open_turns_a_degraded_run_into_zero_with_a_warning(
    monkeypatch: pytest.MonkeyPatch, target: Path
) -> None:
    fake(monkeypatch, scan_for("ERROR_DEGRADED"))

    result = runner.invoke(app, ["gate", "--fail-open", str(target)])

    assert result.exit_code == 0
    assert "WARNING" in result.stderr
    assert "NOT a pass" in result.stderr
    assert "ERROR_DEGRADED" in result.stdout


@pytest.mark.parametrize(
    "verdict", ["BLOCKED_EXPLOIT_CONFIRMED", "PATCHED_VERIFIED", "NEEDS_HUMAN_REVIEW"]
)
def test_fail_open_never_hides_a_finding(
    monkeypatch: pytest.MonkeyPatch, target: Path, verdict: Verdict
) -> None:
    fake(monkeypatch, scan_for(verdict))

    result = runner.invoke(app, ["gate", "--fail-open", str(target)])

    assert result.exit_code == 1
    assert "WARNING" not in result.stderr


def test_a_real_pass_prints_no_fail_open_warning(
    monkeypatch: pytest.MonkeyPatch, target: Path
) -> None:
    fake(monkeypatch, scan_for("PASS_NO_EXPLOIT_CONFIRMED"))

    result = runner.invoke(app, ["gate", "--fail-open", str(target)])

    assert result.exit_code == 0
    assert "WARNING" not in result.stderr


@pytest.mark.parametrize("verdict", [None, "PASS_NO_EXPLOIT_CONFIRMED"])
def test_a_failed_run_is_never_a_pass(
    monkeypatch: pytest.MonkeyPatch, target: Path, verdict: Verdict | None
) -> None:
    fake(monkeypatch, scan_for(verdict, status="FAILED"))

    assert runner.invoke(app, ["gate", str(target)]).exit_code == 2
    assert runner.invoke(app, ["gate", "--fail-open", str(target)]).exit_code == 0


def test_a_failed_run_keeps_a_finding(monkeypatch: pytest.MonkeyPatch, target: Path) -> None:
    fake(monkeypatch, scan_for("BLOCKED_EXPLOIT_CONFIRMED", status="FAILED"))

    assert runner.invoke(app, ["gate", str(target)]).exit_code == 1


def test_no_patch_reaches_the_pipeline(monkeypatch: pytest.MonkeyPatch, target: Path) -> None:
    gate = fake(monkeypatch, scan_for("BLOCKED_EXPLOIT_CONFIRMED"))

    runner.invoke(app, ["gate", str(target)])
    runner.invoke(app, ["gate", "--no-patch", str(target)])

    assert [patch for _, patch in gate.calls] == [True, False]


def test_json_goes_to_stdout_alone(monkeypatch: pytest.MonkeyPatch, target: Path) -> None:
    fake(monkeypatch, scan_for("PATCHED_VERIFIED"))

    result = runner.invoke(app, ["gate", "--json", str(target)])

    assert result.exit_code == 1
    assert json.loads(result.stdout)["verdict"] == "PATCHED_VERIFIED"


def test_the_report_is_markdown_or_json_by_its_suffix(
    monkeypatch: pytest.MonkeyPatch, target: Path, tmp_path: Path
) -> None:
    fake(monkeypatch, scan_for("PATCHED_VERIFIED"))
    markdown, document = tmp_path / "report.md", tmp_path / "report.json"

    runner.invoke(app, ["gate", "--report", str(markdown), str(target)])
    runner.invoke(app, ["gate", "--report", str(document), str(target)])

    assert markdown.read_text().startswith("# Raksa gate report: PATCHED_VERIFIED")
    assert json.loads(document.read_text())["scan_id"] == "scan-1"


def test_a_pass_whose_report_cannot_be_written_is_degraded(
    monkeypatch: pytest.MonkeyPatch, target: Path, tmp_path: Path
) -> None:
    fake(monkeypatch, scan_for("PASS_NO_EXPLOIT_CONFIRMED"))

    result = runner.invoke(
        app, ["gate", "--report", str(tmp_path / "missing" / "r.md"), str(target)]
    )

    assert result.exit_code == 2
    assert "cannot write the report" in result.stderr


def test_a_finding_keeps_its_code_when_the_report_cannot_be_written(
    monkeypatch: pytest.MonkeyPatch, target: Path, tmp_path: Path
) -> None:
    fake(monkeypatch, scan_for("BLOCKED_EXPLOIT_CONFIRMED"))

    result = runner.invoke(
        app, ["gate", "--report", str(tmp_path / "missing" / "r.md"), str(target)]
    )

    assert result.exit_code == 1


def test_control_characters_of_the_scan_never_reach_the_terminal(
    monkeypatch: pytest.MonkeyPatch, target: Path
) -> None:
    sink = SinkInfo(file="evil\x1b[31m.py", line=3, vuln_class="sqli", call="execute\x07")
    fake(
        monkeypatch,
        scan_for(
            "PASS_NO_EXPLOIT_CONFIRMED",
            unresolved_sinks=[sink],
            review_reason="not every sink was tested",
        ),
    )

    result = runner.invoke(app, ["gate", str(target)])

    assert "\x1b" not in result.stdout
    assert "\x07" not in result.stdout
    assert "evil?[31m.py:3" in result.stdout


def test_base_needs_git_diff(target: Path) -> None:
    result = runner.invoke(app, ["gate", "--base", "main", str(target)])

    assert result.exit_code == 2


def test_apply_cannot_be_combined_with_no_patch(target: Path) -> None:
    result = runner.invoke(app, ["gate", "--apply", "--no-patch", str(target)])

    assert result.exit_code == 2


def test_git_diff_outside_a_repository_is_degraded_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch, target: Path
) -> None:
    gate = fake(monkeypatch, scan_for("PASS_NO_EXPLOIT_CONFIRMED"))
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(target.parent.parent))

    result = runner.invoke(app, ["gate", "--git-diff", str(target)])

    assert result.exit_code == 2
    assert "nothing was checked" in result.stderr
    assert gate.calls == []


def test_a_target_that_cannot_be_loaded_is_degraded(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()

    result = runner.invoke(app, ["gate", str(empty)])

    assert result.exit_code == 2
    assert runner.invoke(app, ["gate", "--fail-open", str(empty)]).exit_code == 0


# --- --apply ---------------------------------------------------------------------


def git(root: Path, *args: str) -> str:
    executable = shutil.which("git")
    assert executable is not None
    done = subprocess.run(  # noqa: S603
        [executable, "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(SOURCE)
    git(root, "init", "-q")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "init")
    return root


@requires_git
def test_apply_applies_a_verified_patch_and_still_blocks(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    fake(monkeypatch, scan_for("PATCHED_VERIFIED"))

    result = runner.invoke(app, ["gate", "--apply", str(repo)])

    assert result.exit_code == 1
    assert (repo / "app.py").read_text().endswith("# patched\n")
    assert "patch applied" in result.stderr


@requires_git
def test_apply_works_from_a_subdirectory_of_the_repository(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    service = repo / "service"
    service.mkdir()
    (service / "app.py").write_text(SOURCE)
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "service")
    fake(monkeypatch, scan_for("PATCHED_VERIFIED"))

    result = runner.invoke(app, ["gate", "--apply", str(service)])

    assert (service / "app.py").read_text().endswith("# patched\n")
    assert (repo / "app.py").read_text() == SOURCE
    assert result.exit_code == 1


@requires_git
def test_apply_refuses_a_dirty_worktree_before_the_run(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    gate = fake(monkeypatch, scan_for("PATCHED_VERIFIED"))
    (repo / "app.py").write_text(SOURCE + "# local edit\n")

    result = runner.invoke(app, ["gate", "--apply", str(repo)])

    assert result.exit_code == 2
    assert "uncommitted" in result.stderr
    assert gate.calls == []


def test_apply_refuses_a_target_outside_git(
    monkeypatch: pytest.MonkeyPatch, target: Path, tmp_path: Path
) -> None:
    gate = fake(monkeypatch, scan_for("PATCHED_VERIFIED"))
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))

    result = runner.invoke(app, ["gate", "--apply", str(target)])

    assert result.exit_code == 2
    assert gate.calls == []


@requires_git
def test_apply_does_nothing_without_a_verified_patch(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    fake(monkeypatch, scan_for("BLOCKED_EXPLOIT_CONFIRMED"))

    result = runner.invoke(app, ["gate", "--apply", str(repo)])

    assert result.exit_code == 1
    assert (repo / "app.py").read_text() == SOURCE
    assert "no verified patch" in result.stderr


@requires_git
def test_apply_leaves_the_tree_alone_when_the_patch_does_not_fit(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    response = scan_for("PATCHED_VERIFIED", unified_diff=DIFF.replace("FastAPI()", "Other()"))
    fake(monkeypatch, response)

    result = runner.invoke(app, ["gate", "--apply", str(repo)])

    assert result.exit_code == 1
    assert (repo / "app.py").read_text() == SOURCE
    assert "--apply failed" in result.stderr


# --- the real pipeline -------------------------------------------------------------


def test_without_a_sandbox_the_real_pipeline_is_degraded_and_shows_its_stages(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings = Settings(_env_file=None, ledger_path=tmp_path / "ledger.sqlite3")
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr(main, "_runners", lambda _settings: [])

    result = runner.invoke(app, ["gate", str(FIXTURE)])

    assert result.exit_code == 2
    assert "SANDBOX_UNAVAILABLE" in result.stdout
    assert "raksa gate: recon: running" in result.stderr
    assert "raksa gate: ledger: completed" in result.stderr
    assert (tmp_path / "ledger.sqlite3").is_file()
    assert runner.invoke(app, ["gate", "--fail-open", str(FIXTURE)]).exit_code == 0


def test_a_crash_of_the_pipeline_is_degraded_never_blocked(
    monkeypatch: pytest.MonkeyPatch, target: Path
) -> None:
    async def crash(request: main._Request, *, patch: bool) -> ScanResponse:
        raise RuntimeError("boom with a secret value")

    monkeypatch.setattr(main, "_run_gate", crash)

    result = runner.invoke(app, ["gate", str(target)])

    assert result.exit_code == 2
    assert "RuntimeError" in result.stderr
    assert "secret value" not in result.stderr
