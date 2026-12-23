"""Bandit runs over the bundle: neither `# nosec` nor a `.bandit` file hides a finding."""

import tempfile
from pathlib import Path

import pytest

from raksa_core.recon.bandit import BanditScanError, scan_bandit
from raksa_core.schemas import BanditFinding, SinkInfo, TargetBundle

VULNERABLE = """\
import subprocess


def run(user_input: str) -> str:
    subprocess.call("ls " + user_input, shell=True)  # nosec
    return user_input
"""


def _bundle(files: dict[str, str], entry: str = "app/main.py") -> TargetBundle:
    return TargetBundle(files=files, entry_file=entry)


def _by_test(findings: list[BanditFinding], test_id: str) -> list[BanditFinding]:
    return [finding for finding in findings if finding.test_id == test_id]


def test_a_nosec_comment_in_the_target_does_not_hide_a_finding() -> None:
    findings = scan_bandit(_bundle({"app/main.py": VULNERABLE}))
    assert [finding.test_id for finding in _by_test(findings, "B602")] == ["B602"]


def test_a_bandit_file_in_the_target_does_not_hide_a_finding() -> None:
    files = {
        "app/main.py": VULNERABLE,
        ".bandit": "skips: B602\n",
        "bandit.yaml": "skips:\n  - B602\n",
    }
    findings = scan_bandit(_bundle(files))
    assert [finding.test_id for finding in _by_test(findings, "B602")] == ["B602"]


def test_the_working_directory_of_the_user_is_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "outside.py").write_text(VULNERABLE, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    findings = scan_bandit(_bundle({"app/main.py": VULNERABLE}))
    assert {finding.file for finding in findings} == {"app/main.py"}


def test_a_finding_carries_the_bundle_path_and_the_shared_scale() -> None:
    findings = scan_bandit(_bundle({"app/main.py": VULNERABLE}))
    finding = _by_test(findings, "B602")[0]
    assert finding.file == "app/main.py"
    assert finding.line == 5
    assert finding.severity == "HIGH"
    assert finding.confidence == "HIGH"
    assert "shell=True" in finding.message


def test_a_finding_on_the_line_of_one_of_our_sinks_is_dropped() -> None:
    sinks = [
        SinkInfo(
            file="app/main.py",
            line=5,
            vuln_class="cmdi",
            call="subprocess.call",
        )
    ]
    findings = scan_bandit(_bundle({"app/main.py": VULNERABLE}), sinks)
    assert _by_test(findings, "B602") == []
    assert _by_test(findings, "B404"), "the other findings of the file stay"


def test_a_finding_that_is_not_on_the_line_of_a_sink_stays() -> None:
    sinks = [
        SinkInfo(
            file="app/main.py",
            line=4,
            vuln_class="cmdi",
            call="subprocess.call",
        )
    ]
    findings = scan_bandit(_bundle({"app/main.py": VULNERABLE}), sinks)
    assert _by_test(findings, "B602")


def test_a_file_that_is_not_python_is_not_scanned() -> None:
    files = {
        "app/main.py": VULNERABLE,
        "notes.txt": "subprocess.call('ls', shell=True)\n",
        "app/config.yaml": "password: hunter2\n",
    }
    findings = scan_bandit(_bundle(files))
    assert {finding.file for finding in findings} == {"app/main.py"}


def test_a_bundle_key_that_leaves_the_target_is_refused() -> None:
    files = {"../escape.py": VULNERABLE}
    with pytest.raises(BanditScanError, match="inside the target"):
        scan_bandit(_bundle(files, entry="../escape.py"))


def test_a_bundle_key_with_a_null_byte_is_refused() -> None:
    files = {"app/mai\x00n.py": VULNERABLE}
    with pytest.raises(BanditScanError, match="inside the target"):
        scan_bandit(_bundle(files, entry="app/mai\x00n.py"))


def test_a_bundle_without_python_files_gives_no_findings() -> None:
    assert scan_bandit(_bundle({"notes.txt": "nothing to scan\n"}, entry="notes.txt")) == []


def test_two_keys_that_fight_over_one_path_fail_the_scan() -> None:
    files = {"app/main.py": VULNERABLE, "app/main.py/other.py": VULNERABLE}
    with pytest.raises(BanditScanError, match="cannot be written"):
        scan_bandit(_bundle(files))


def test_the_same_bundle_always_gives_the_same_findings() -> None:
    files = {"app/main.py": VULNERABLE, "app/other.py": VULNERABLE}
    first = scan_bandit(_bundle(files))
    second = scan_bandit(_bundle(files))
    assert first == second
    assert [finding.file for finding in first] == sorted(finding.file for finding in first)


def test_a_file_with_a_syntax_error_fails_the_scan() -> None:
    files = {"app/broken.py": "def run(:\n", "app/main.py": VULNERABLE}
    with pytest.raises(BanditScanError, match="could not scan"):
        scan_bandit(_bundle(files))


def test_the_error_names_the_bundle_key_and_not_the_temporary_path() -> None:
    files = {"app/broken.py": "def run(:\n"}
    with pytest.raises(BanditScanError) as error:
        scan_bandit(_bundle(files, entry="app/broken.py"))
    assert "app/broken.py" in str(error.value)
    assert "raksa-bandit" not in str(error.value)


def test_a_file_with_a_character_that_cannot_be_written_fails_the_scan() -> None:
    files = {"app/main.py": "value = '\ud800'\n"}
    with pytest.raises(BanditScanError, match="cannot be written as UTF-8"):
        scan_bandit(_bundle(files))


def test_the_temporary_directory_of_the_scan_is_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    scan_bandit(_bundle({"app/main.py": VULNERABLE}))
    assert list(tmp_path.iterdir()) == []
