"""Tests for `raksa check`."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raksa_cli import main
from raksa_cli.main import app
from raksa_core.logging import get_logger
from raksa_core.schemas import (
    BanditFinding,
    DependencyCheckResult,
    PackageStatus,
    StaticScanResult,
)

runner = CliRunner()

CLEAN = "from fastapi import FastAPI\n\napp = FastAPI()\n"
SQLI = (
    "from fastapi import FastAPI\n\n"
    "app = FastAPI()\n\n"
    "@app.get('/items/{item_id}')\n"
    "def get_item(item_id, cursor):\n"
    '    cursor.execute(f"SELECT * FROM items WHERE id = {item_id}")\n'
)


def _no_dependencies(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(manifest: Path) -> DependencyCheckResult:
        return DependencyCheckResult()

    monkeypatch.setattr(main, "_check_dependencies", fake)


def _dependencies(monkeypatch: pytest.MonkeyPatch, *packages: PackageStatus) -> list[Path]:
    seen: list[Path] = []

    async def fake(manifest: Path) -> DependencyCheckResult:
        seen.append(manifest)
        return DependencyCheckResult(packages=list(packages))

    monkeypatch.setattr(main, "_check_dependencies", fake)
    return seen


def test_a_clean_file_exits_zero_and_says_this_is_feedback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_dependencies(monkeypatch)
    target = tmp_path / "app.py"
    target.write_text(CLEAN)

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 0
    assert "feedback only, not the merge gate" in result.stdout
    assert "No dangerous calls found." in result.stdout


def test_a_sqli_line_is_printed_and_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_dependencies(monkeypatch)
    target = tmp_path / "app.py"
    target.write_text(SQLI)
    line = next(
        number for number, text in enumerate(SQLI.splitlines(), 1) if "cursor.execute" in text
    )

    result = runner.invoke(app, ["check", "--fast", str(target)])

    assert result.exit_code == 1
    assert f"app.py:{line}" in result.stdout
    assert "possible" in result.stdout.lower()
    assert "feedback only, not the merge gate" in result.stdout


def test_json_prints_both_results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _dependencies(monkeypatch, PackageStatus(name="fastapi", status="VERIFIED"))
    target = tmp_path / "app.py"
    target.write_text(SQLI)

    result = runner.invoke(app, ["check", "--json", str(target)])
    payload = json.loads(result.stdout)

    assert result.exit_code == 1
    assert "feedback only, not the merge gate" in payload["note"]
    assert payload["static_scan"]["dangerous_sinks"][0]["vuln_class"] == "sqli"
    assert payload["dependency_check"] == {"packages": [{"name": "fastapi", "status": "VERIFIED"}]}


def test_a_hallucinated_dependency_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _dependencies(monkeypatch, PackageStatus(name="fake-pkg", status="HALLUCINATED_404"))
    target = tmp_path / "app.py"
    target.write_text(CLEAN)

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 1
    assert "fake-pkg: HALLUCINATED_404" in result.stdout


def test_an_offline_dependency_check_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _dependencies(monkeypatch, PackageStatus(name="fastapi", status="UNVERIFIED_OFFLINE"))
    target = tmp_path / "app.py"
    target.write_text(CLEAN)

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 2
    assert "fastapi: UNVERIFIED_OFFLINE" in result.stdout


def test_a_failing_recon_part_exits_two(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_dependencies(monkeypatch)
    logger = get_logger("core.recon")

    def broken(bundle: object) -> StaticScanResult:
        logger.warning("recon part sqli:app.py failed: RuntimeError: boom")
        return StaticScanResult()

    monkeypatch.setattr(main, "scan_bundle", broken)
    target = tmp_path / "app.py"
    target.write_text(CLEAN)

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 2


def test_a_manifest_file_runs_the_dependency_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _dependencies(monkeypatch, PackageStatus(name="fastapi", status="VERIFIED"))
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("fastapi==0.168.4\n")

    result = runner.invoke(app, ["check", str(manifest)])

    assert result.exit_code == 0
    assert seen == [manifest]


def test_a_directory_checks_python_and_dependencies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _dependencies(monkeypatch, PackageStatus(name="fastapi", status="VERIFIED"))
    (tmp_path / "app.py").write_text(SQLI)
    (tmp_path / "requirements.txt").write_text("fastapi==0.168.4\n")

    result = runner.invoke(app, ["check", str(tmp_path)])

    assert result.exit_code == 1
    assert "app.py:7" in result.stdout
    assert seen == [tmp_path]


def test_a_bandit_finding_is_printed_with_its_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_dependencies(monkeypatch)
    target = tmp_path / "app.py"
    target.write_text('password = "hardcoded_secret_value"\n')

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 1
    assert "app.py:1" in result.stdout
    assert "B105" in result.stdout


def test_a_non_python_file_exits_degraded(tmp_path: Path) -> None:
    target = tmp_path / "notes.txt"
    target.write_text("hello")

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 2
    assert "nothing was checked" not in result.stdout


def test_a_python_file_with_a_syntax_error_is_named_and_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_dependencies(monkeypatch)
    target = tmp_path / "bad.py"
    target.write_text("def f(:\n    eval(input())\n")

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 2
    assert "bad.py" in result.stdout
    assert "bad.py" in result.stderr
    assert "No dangerous calls found." not in result.stdout


def test_a_python_file_with_spaces_and_a_syntax_error_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_dependencies(monkeypatch)
    target = tmp_path / "my bad.py"
    target.write_text("def f(:\n    eval(input())\n")

    result = runner.invoke(app, ["check", str(target)])

    assert result.exit_code == 2
    assert "my bad.py" in result.stdout
    assert "my bad.py" in result.stderr


def test_a_suffix_manifest_runs_the_dependency_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _dependencies(monkeypatch, PackageStatus(name="fastapi", status="VERIFIED"))
    manifest = tmp_path / "dev-requirements.txt"
    manifest.write_text("fastapi==0.168.4\n")

    result = runner.invoke(app, ["check", str(manifest)])

    assert result.exit_code == 0
    assert seen == [manifest]


def test_a_hostile_name_and_message_leave_no_escape_byte_in_the_text_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_dependencies(monkeypatch)
    name = "evil\x1b]0;title\x07.py"
    target = tmp_path / name
    target.write_text(CLEAN)

    def hostile(bundle: object) -> StaticScanResult:
        return StaticScanResult(
            bandit_findings=[
                BanditFinding(
                    file=name,
                    line=1,
                    test_id="B105",
                    severity="LOW",
                    confidence="HIGH",
                    message="password: \x1b[2J\x1b]0;spoof\x07",
                )
            ]
        )

    monkeypatch.setattr(main, "scan_bundle", hostile)

    result = runner.invoke(app, ["check", str(target)], color=True)

    assert result.exit_code == 1
    assert "\x1b" not in result.stdout
    assert "\x1b" not in result.stderr
    assert "\x07" not in result.stdout
    assert "evil?]0;title?.py:1 [B105] password: ?[2J?]0;spoof?" in result.stdout


def test_a_hostile_name_in_the_not_checked_echo_is_plain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_dependencies(monkeypatch)
    name = "bad\x1b[2J.py"
    target = tmp_path / name
    target.write_text("def f(:\n    eval(input())\n")

    result = runner.invoke(app, ["check", str(target)], color=True)

    assert result.exit_code == 2
    assert "\x1b" not in result.stdout
    assert "\x1b" not in result.stderr
    assert "bad?[2J.py" in result.stdout
    assert "bad?[2J.py" in result.stderr


def test_a_hostile_path_in_an_error_echo_is_plain(tmp_path: Path) -> None:
    target = tmp_path / "notes\x1b[2J.txt"
    target.write_text("hello")

    result = runner.invoke(app, ["check", str(target)], color=True)

    assert result.exit_code == 2
    assert "\x1b" not in result.stdout
    assert "\x1b" not in result.stderr
    assert "notes?[2J.txt" in result.stderr


EXAMPLE_FIXTURES = ("idor-invoice", "sqli-search", "benign-admin-route")


def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    def fail(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network must not be used for a built-in example")

    monkeypatch.setattr(httpx, "AsyncClient", fail)


def test_an_example_runs_offline_outside_the_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_network(monkeypatch)
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["check", "--example", "idor-invoice"])

    assert result.exit_code == 1
    assert "feedback only, not the merge gate" in result.stdout
    assert "Possible issues (1)" in result.stdout
    assert "app.py:" in result.stdout
    assert "another customer's data" in result.stdout


@pytest.mark.parametrize("name", EXAMPLE_FIXTURES)
def test_every_builtin_example_runs(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_network(monkeypatch)
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["check", "--example", name])

    assert result.exit_code in (0, 1)
    assert "feedback only, not the merge gate" in result.stdout


def test_an_example_works_with_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_network(monkeypatch)
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["check", "--example", "idor-invoice", "--json"])

    payload = json.loads(result.stdout)
    assert result.exit_code == 1
    assert payload["static_scan"]["dangerous_sinks"][0]["vuln_class"] == "idor"


def test_an_unknown_example_lists_the_valid_names() -> None:
    result = runner.invoke(app, ["check", "--example", "not-an-example"])

    assert result.exit_code == 2
    assert "not-an-example" in result.output
    for name in EXAMPLE_FIXTURES:
        assert name in result.output


def test_an_example_cannot_be_combined_with_a_path(tmp_path: Path) -> None:
    target = tmp_path / "app.py"
    target.write_text(CLEAN)

    result = runner.invoke(app, ["check", "--example", "idor-invoice", str(target)])

    assert result.exit_code == 2
    assert "cannot be combined with a path" in result.output


def test_check_needs_a_path_or_an_example() -> None:
    result = runner.invoke(app, ["check"])

    assert result.exit_code == 2
