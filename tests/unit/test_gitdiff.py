"""Tests for mapping a git diff to changed lines in a TargetBundle."""

import shutil
import subprocess
from pathlib import Path

import pytest

from raksa_core.gitdiff import (
    GitDiffError,
    _parse_diff,
    _validate_ref,
    diff_changed_lines,
    fill_changed_lines,
    resolve_base,
)
from raksa_core.schemas import TargetBundle

requires_git = pytest.mark.skipif(
    shutil.which("git") is None,
    reason="git is not installed in the CI image",
)


def _git(repo: Path, *args: str) -> str:
    """Run git in a temporary repository with a deterministic identity."""
    git = shutil.which("git")
    assert git is not None
    result = subprocess.run(  # noqa: S603  # nosec B603
        [
            git,
            "-C",
            str(repo),
            "-c",
            "user.name=Raksa Test",
            "-c",
            "user.email=test@example.invalid",
            *args,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _repository(tmp_path: Path) -> Path:
    """A repository with one commit on main and a feature branch on top."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "main.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n", encoding="utf-8"
    )
    (repo / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "checkout", "-q", "-b", "feature")
    return repo


def test_a_ref_starting_with_a_dash_is_rejected() -> None:
    with pytest.raises(GitDiffError, match="invalid base ref"):
        _validate_ref("--upload-pack=touch /tmp/pwned")


def test_an_empty_ref_is_rejected() -> None:
    with pytest.raises(GitDiffError, match="invalid base ref"):
        _validate_ref("")


def test_the_diff_parser_handles_rename_deletion_and_new_file() -> None:
    diff = """\
diff --git a/main.py b/main.py
index 111..222 100644
--- a/main.py
+++ b/main.py
@@ -3,0 +4,2 @@
+    return {"status": "ok"}
+    # second line
diff --git a/old.py b/new.py
similarity index 80%
rename from old.py
rename to new.py
index 333..444 100644
--- a/old.py
+++ b/new.py
@@ -1 +1 @@
-X = 1
+X = 2
diff --git a/deleted.py b/deleted.py
deleted file mode 100644
index 555..000
--- a/deleted.py
+++ /dev/null
@@ -1,2 +0,0 @@
-GONE = 1
-GONE = 2
diff --git a/added.py b/added.py
new file mode 100644
index 000..666
--- /dev/null
+++ b/added.py
@@ -0,0 +1,2 @@
+NEW = 1
+NEW = 2
"""
    assert _parse_diff(diff) == {
        "main.py": [4, 5],
        "new.py": [1],
        "deleted.py": [1, 2],
        "added.py": [1, 2],
    }


def test_an_added_line_starting_with_two_plus_signs_is_not_a_header() -> None:
    diff = """\
diff --git a/m.py b/m.py
--- a/m.py
+++ b/m.py
@@ -3,0 +4,2 @@
+    \"\"\"
+++ evil.py
+    \"\"\"
"""
    assert _parse_diff(diff) == {"m.py": [4, 5]}


def test_a_path_with_spaces_does_not_keep_the_trailing_tab() -> None:
    diff = (
        "diff --git a/my app.py b/my app.py\n"
        "--- a/my app.py\t\n"
        "+++ b/my app.py\t\n"
        "@@ -0,0 +1 @@\n"
        "+X = 1\n"
    )
    assert _parse_diff(diff) == {"my app.py": [1]}


@requires_git
def test_changed_lines_default_to_the_merge_base(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    # Another commit on the default branch must not leak into the diff.
    _git(repo, "checkout", "-q", "main")
    (repo / "unrelated.py").write_text("UNRELATED = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "unrelated")
    _git(repo, "checkout", "-q", "feature")
    content = (repo / "main.py").read_text(encoding="utf-8")
    (repo / "main.py").write_text(
        content + '@app.get("/health")\ndef health() -> None: ...\n', encoding="utf-8"
    )

    changed = diff_changed_lines(repo)

    assert changed == {"main.py": [4, 5]}


@requires_git
def test_base_ref_overrides_the_merge_base(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    (repo / "helper.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "change helper")
    head = _git(repo, "rev-parse", "HEAD")

    assert diff_changed_lines(repo, base=head) == {}
    assert diff_changed_lines(repo, base="HEAD~1") == {"helper.py": [1]}


@requires_git
def test_a_rename_maps_to_the_new_path(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    _git(repo, "mv", "helper.py", "settings.py")
    (repo / "settings.py").write_text("VALUE = 1\nEXTRA = 2\n", encoding="utf-8")

    changed = diff_changed_lines(repo)

    assert "settings.py" in changed
    assert "helper.py" not in changed
    assert 2 in changed["settings.py"]


@requires_git
def test_a_deletion_reports_the_deleted_lines(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    (repo / "helper.py").unlink()

    changed = diff_changed_lines(repo)

    assert changed.get("helper.py") == [1]


@requires_git
def test_a_new_file_reports_its_lines(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    (repo / "routes.py").write_text("ROUTES = 1\nMORE = 2\n", encoding="utf-8")
    _git(repo, "add", "routes.py")

    changed = diff_changed_lines(repo)

    assert changed.get("routes.py") == [1, 2]


@requires_git
def test_an_option_like_ref_is_rejected_before_calling_git(tmp_path: Path) -> None:
    repo = _repository(tmp_path)

    with pytest.raises(GitDiffError, match="invalid base ref"):
        resolve_base(repo, "--upload-pack=touch /tmp/pwned")


@requires_git
def test_a_shallow_clone_asks_for_more_history(tmp_path: Path) -> None:
    source = _repository(tmp_path)
    # The default branch and the feature branch diverged; a depth-1 clone of
    # the feature branch does not contain their merge base.
    _git(source, "checkout", "-q", "main")
    (source / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8")
    _git(source, "add", ".")
    _git(source, "commit", "-q", "-m", "extra history")
    _git(source, "checkout", "-q", "feature")
    (source / "main.py").write_text("CHANGED = 1\n", encoding="utf-8")
    _git(source, "add", ".")
    _git(source, "commit", "-q", "-m", "feature change")
    shallow = tmp_path / "shallow"
    _git(
        tmp_path,
        "clone",
        "-q",
        "--depth=1",
        "--branch",
        "feature",
        f"file://{source}",
        str(shallow),
    )

    with pytest.raises(GitDiffError, match="fetch more history"):
        resolve_base(shallow)


@requires_git
def test_fill_changed_lines_only_changes_priority(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    content = (repo / "main.py").read_text(encoding="utf-8")
    (repo / "main.py").write_text(content + "NEW_LINE = 1\n", encoding="utf-8")
    bundle = TargetBundle(
        files={
            "main.py": (repo / "main.py").read_text(encoding="utf-8"),
            "helper.py": (repo / "helper.py").read_text(encoding="utf-8"),
        },
        entry_file="main.py",
    )

    result = fill_changed_lines(bundle, repo)

    assert result.files == bundle.files
    assert result.entry_file == "main.py"
    assert result.changed_lines == {"main.py": [4]}
    assert "helper.py" in result.files


@requires_git
def test_fill_changed_lines_rebases_to_a_subdirectory(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    _git(repo, "checkout", "-q", "main")
    service = repo / "svc"
    service.mkdir()
    (service / "app.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n\nDIFFERENT = 1\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "add service")
    _git(repo, "checkout", "-q", "-b", "feature-svc")
    (service / "app.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n\nDIFFERENT = 1\n\nNEW = 1\n",
        encoding="utf-8",
    )
    bundle = TargetBundle(
        files={"app.py": (service / "app.py").read_text(encoding="utf-8")},
        entry_file="app.py",
    )

    result = fill_changed_lines(bundle, service)

    assert result.changed_lines == {"app.py": [6, 7]}


@requires_git
def test_a_pure_deletion_hunk_uses_new_side_coordinates(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    _git(repo, "checkout", "-q", "main")
    original = [f"L{index}\n" for index in range(1, 11)]
    (repo / "a.py").write_text("".join(original), encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "add a.py")
    _git(repo, "checkout", "-q", "-b", "feature-delete")
    updated = ["N1\n", "N2\n", "N3\n", *original[:7], original[9]]
    (repo / "a.py").write_text("".join(updated), encoding="utf-8")

    assert diff_changed_lines(repo) == {"a.py": [1, 2, 3, 10, 11]}


@requires_git
def test_a_path_with_spaces_is_kept_by_fill_changed_lines(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    spaced = repo / "my app.py"
    spaced.write_text("ONE = 1\nTWO = 2\n", encoding="utf-8")
    _git(repo, "add", "my app.py")
    bundle = TargetBundle(
        files={
            "main.py": (repo / "main.py").read_text(encoding="utf-8"),
            "my app.py": spaced.read_text(encoding="utf-8"),
        },
        entry_file="main.py",
    )

    result = fill_changed_lines(bundle, repo)

    assert result.changed_lines == {"my app.py": [1, 2]}


@requires_git
def test_a_base_ref_named_like_a_file_is_disambiguated(tmp_path: Path) -> None:
    repo = _repository(tmp_path)
    _git(repo, "branch", "dev", "HEAD")
    (repo / "dev").write_text("not a ref\n", encoding="utf-8")
    (repo / "helper.py").write_text("VALUE = 3\n", encoding="utf-8")

    assert diff_changed_lines(repo, base="dev") == {"helper.py": [1]}
