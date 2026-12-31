import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from raksa_cli.exit_codes import exit_code_for
from raksa_cli.main import app
from raksa_cli.render import render_gate
from raksa_core import __version__
from raksa_core.redaction import Redactor
from raksa_core.schemas import ScanResponse, Verdict

runner = CliRunner()

WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "raksa.yml"


def _scan(verdict: Verdict) -> ScanResponse:
    fields: dict[str, object] = {"scan_id": "scan-1", "status": "COMPLETED", "verdict": verdict}
    if verdict == "PATCHED_VERIFIED":
        fields["unified_diff"] = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x\n+y\n"
        fields["oracle_result"] = {
            "boot_ok": True,
            "health_status": 200,
            "exploit_blocked": True,
            "canary_leaked": False,
            "smoke_tests_passed": True,
            "promoted_smoke_count": 2,
        }
    if verdict == "NEEDS_HUMAN_REVIEW":
        fields["review_reason"] = "no patch passed"
    if verdict == "ERROR_DEGRADED":
        fields["degraded_reason"] = "LLM_PROVIDER_ERROR"
        fields["execution_mode"] = "DEGRADED_STATIC_ONLY"
    return ScanResponse.model_validate(fields)


def _workflow() -> dict[str, object]:
    data = yaml.safe_load(WORKFLOW.read_text())
    assert isinstance(data, dict)
    return data


def _workflow_step(name: str) -> dict[str, object]:
    data = _workflow()
    jobs = data["jobs"]
    assert isinstance(jobs, dict)
    steps = jobs["gate"]["steps"]
    assert isinstance(steps, list)
    return next(step for step in steps if step.get("name") == name)


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        ("PASS_NO_EXPLOIT_CONFIRMED", 0),
        ("BLOCKED_EXPLOIT_CONFIRMED", 1),
        ("PATCHED_VERIFIED", 1),
        ("NEEDS_HUMAN_REVIEW", 1),
        ("ERROR_DEGRADED", 2),
    ],
)
def test_exit_codes(verdict: Verdict, expected: int) -> None:
    assert exit_code_for(verdict) == expected


def test_fail_open_only_affects_degraded_runs() -> None:
    assert exit_code_for("ERROR_DEGRADED", fail_open=True) == 0
    assert exit_code_for("BLOCKED_EXPLOIT_CONFIRMED", fail_open=True) == 1


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == __version__


def test_unimplemented_commands_never_report_success() -> None:
    result = runner.invoke(app, ["mcp"])
    assert result.exit_code == 2
    assert "nothing was checked" in result.stderr


def test_patched_verified_renders_amber_action_required() -> None:
    output = render_gate(_scan("PATCHED_VERIFIED"), redactor=Redactor())

    assert "AMBER" in output
    assert "Action Required" in output
    assert "Blocked (exit 1) — Verified Patch Ready to Apply" in output
    assert "GREEN" not in output


def test_pass_renders_green() -> None:
    output = render_gate(_scan("PASS_NO_EXPLOIT_CONFIRMED"), redactor=Redactor())

    assert "GREEN" in output
    assert "AMBER" not in output


def test_only_pass_is_green() -> None:
    reds = ("BLOCKED_EXPLOIT_CONFIRMED", "PATCHED_VERIFIED", "NEEDS_HUMAN_REVIEW", "ERROR_DEGRADED")
    for verdict in reds:
        assert "GREEN" not in render_gate(_scan(verdict), redactor=Redactor())


@pytest.mark.parametrize(
    ("on_missing_secrets", "expected_code", "expected_output"),
    [("static-only", 0, "has_llm_secrets=false"), ("fail", 2, "has_llm_secrets=false")],
)
def test_missing_llm_secrets_handling(
    tmp_path: Path, on_missing_secrets: str, expected_code: int, expected_output: str
) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    step = _workflow_step("Detect LLM secrets")
    script = step["run"]
    assert isinstance(script, str)
    output = tmp_path / "github_output"
    output.write_text("")
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_OUTPUT": str(output),
        "INPUT_ON_MISSING_SECRETS": on_missing_secrets,
    }

    result = subprocess.run(  # noqa: S603
        [bash, "-c", script], env=env, capture_output=True, text=True, check=False
    )

    assert result.returncode == expected_code, result.stderr
    assert expected_output in output.read_text()


def test_flow1_fallback_writes_the_report_and_fails_on_findings(tmp_path: Path) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    step = _workflow_step("Run the gate")
    script = step["run"]
    assert isinstance(script, str)
    fake = tmp_path / "raksa-venv" / "bin" / "raksa"
    fake.parent.mkdir(parents=True)
    fake.write_text(
        '#!/usr/bin/env bash\necho "$*" > "${RUNNER_TEMP}/calls"\necho finding\nexit 1\n'
    )
    fake.chmod(0o755)
    env = {
        "PATH": os.environ["PATH"],
        "RUNNER_TEMP": str(tmp_path),
        "HAS_LLM_SECRETS": "false",
        "INPUT_FAIL_OPEN": "false",
        "INPUT_PATH": ".",
    }

    result = subprocess.run(  # noqa: S603
        [bash, "-c", script], env=env, capture_output=True, text=True, check=False
    )

    assert result.returncode == 1
    assert (tmp_path / "raksa" / "report.md").read_text() == "finding\n"
    assert (tmp_path / "calls").read_text().strip() == "check ."


def test_workflow_is_fork_pr_safe() -> None:
    data = _workflow()
    workflow_call = data[True]["workflow_call"]  # PyYAML parses the YAML key `on` as True.
    assert workflow_call["inputs"]["on-missing-secrets"]["default"] == "static-only"
    assert workflow_call["secrets"]["RAKSA_LLM_API_KEY"]["required"] is False
    assert workflow_call["secrets"]["RAKSA_LLM_MODEL"]["required"] is False

    checkout = _workflow_step("Checkout")
    assert checkout["with"]["persist-credentials"] is False
    build = _workflow_step("Build the sandbox image")
    assert build["if"] == "steps.secrets.outputs.has_llm_secrets == 'true'"
    summary = _workflow_step("Write the job summary")
    assert isinstance(summary["run"], str)
    assert '[ "$HAS_LLM_SECRETS" = "false" ]' in summary["run"]
    assert (
        "Flow 2 dynamic exploit/IDOR checks were skipped because LLM secrets are "
        "unavailable on fork PRs." in summary["run"]
    )
    assert "pull_request_target" not in WORKFLOW.read_text()
