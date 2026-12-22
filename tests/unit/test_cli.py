from pathlib import Path

import pytest
from typer.testing import CliRunner

from raksa_cli.exit_codes import exit_code_for
from raksa_cli.main import app
from raksa_core import __version__
from raksa_core.schemas import Verdict

runner = CliRunner()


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


@pytest.mark.parametrize("command", ["check", "gate"])
def test_unimplemented_checks_never_report_success(command: str, tmp_path: Path) -> None:
    result = runner.invoke(app, [command, str(tmp_path)])
    assert result.exit_code == 2
    assert "nothing was checked" in result.stderr
