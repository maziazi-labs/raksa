"""Map `git diff --unified=0` to changed lines in a `TargetBundle`.

When `raksa gate --git-diff` runs, the routes touched by the pull request are
tested first. The changed lines only set priority: the bundle keeps every file
and every sink, so the sandbox still scans the whole module.

Git is called with an argument list, never through a shell, and a base ref
that starts with `-` is rejected before it can be mistaken for an option.
"""

import re
import shutil
import subprocess  # nosec B404
from pathlib import Path

from raksa_core.schemas import TargetBundle

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DEFAULT_BRANCHES = ("main", "master")


class GitDiffError(Exception):
    """The changed lines of the target could not be computed."""


def resolve_base(root: Path, base: str | None = None) -> str:
    """The ref to diff against: ``base`` or the merge base with the default branch."""
    if base is not None:
        _validate_ref(base)
        return base
    default = _default_branch(root)
    result = _run_git(root, ["merge-base", "HEAD", default])
    if result.returncode != 0:
        if _is_shallow(root):
            raise GitDiffError(
                "shallow clone: fetch more history (for example `git fetch --unshallow`) "
                "to find the merge base with the default branch"
            ) from None
        raise GitDiffError(
            f"cannot find a merge base with {default!r}: {result.stderr.strip()}"
        ) from None
    return result.stdout.strip()


def diff_changed_lines(root: Path, base: str | None = None) -> dict[str, list[int]]:
    """Changed line numbers of the diff from ``base`` to the working tree.

    The keys are POSIX paths relative to the root of the git repository,
    including renamed, deleted and newly added tracked files. Untracked files
    are not part of a git diff and are therefore not reported.
    """
    resolved = resolve_base(root, base)
    result = _run_git(
        root,
        [
            "diff",
            "--unified=0",
            "--no-ext-diff",
            "--no-color",
            "--find-renames",
            resolved,
            "--",
        ],
    )
    if result.returncode != 0:
        if _is_shallow(root):
            raise GitDiffError(
                "shallow clone: fetch more history (for example `git fetch --unshallow`) "
                "to run the diff"
            ) from None
        raise GitDiffError(f"git diff failed: {result.stderr.strip()}") from None
    return _parse_diff(result.stdout)


def fill_changed_lines(
    bundle: TargetBundle,
    root: Path,
    base: str | None = None,
) -> TargetBundle:
    """Return a copy of ``bundle`` whose ``changed_lines`` come from the git diff.

    ``files`` and ``entry_file`` are copied untouched: changed lines only
    change priority and never remove a sink from the scan. Paths are rebased
    to ``root`` so they match the keys of ``bundle.files``.
    """
    root = root.resolve()
    changed = diff_changed_lines(root, base)
    toplevel = _toplevel(root)
    prefix = root.relative_to(toplevel).as_posix() if root != toplevel else ""
    selected: dict[str, list[int]] = {}
    for path, lines in changed.items():
        if prefix and not path.startswith(f"{prefix}/"):
            continue
        relative = path[len(prefix) + 1 :] if prefix else path
        if relative in bundle.files:
            selected[relative] = lines
    return bundle.model_copy(update={"changed_lines": selected})


def _validate_ref(ref: str) -> None:
    """A base ref must not look like a git option or hold control characters."""
    if not ref or ref.startswith("-") or any(ord(char) < 32 for char in ref):
        raise GitDiffError(
            "invalid base ref: it must not be empty, start with '-' or contain control characters"
        )


def _run_git(root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run git in ``root`` with a fixed argument list and never a shell."""
    git = shutil.which("git")
    if git is None:
        raise GitDiffError("git is not installed; cannot compute changed lines")
    return subprocess.run(  # noqa: S603  # nosec B603
        [git, "-C", str(root), "-c", "core.quotePath=false", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _default_branch(root: Path) -> str:
    """The default branch of the repository, preferring the remote HEAD."""
    result = _run_git(root, ["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"])
    if result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    for candidate in _DEFAULT_BRANCHES:
        if _run_git(root, ["rev-parse", "--verify", "--quiet", candidate]).returncode == 0:
            return candidate
    if _is_shallow(root):
        raise GitDiffError(
            "shallow clone: fetch more history (for example `git fetch --unshallow`) "
            "to find the default branch"
        ) from None
    raise GitDiffError("cannot determine the default branch; pass --base <ref> explicitly")


def _is_shallow(root: Path) -> bool:
    """Whether ``root`` is the top level of a shallow clone."""
    result = _run_git(root, ["rev-parse", "--is-shallow-repository"])
    return result.returncode == 0 and result.stdout.strip() == "true"


def _toplevel(root: Path) -> Path:
    """The root of the repository that holds ``root``."""
    result = _run_git(root, ["rev-parse", "--show-toplevel"])
    if result.returncode != 0:
        raise GitDiffError(f"not a git repository: {result.stderr.strip()}")
    return Path(result.stdout.strip()).resolve()


def _parse_diff(output: str) -> dict[str, list[int]]:
    """Line numbers of every changed hunk in `git diff --unified=0` output.

    A deleted file has ``+++ /dev/null``, so its line numbers come from the
    old side of the hunk. A pure deletion hunk in a file that still exists is
    mapped to the lines around the deletion on the new side: ``+c,0`` means
    the gap is between new lines ``c`` and ``c + 1``. A rename has its hunks
    under the new path.
    """
    changed: dict[str, list[int]] = {}
    current: str | None = None
    old_side = False
    in_header = False
    for line in output.splitlines():
        if line.startswith("diff --git "):
            current = None
            old_side = False
            in_header = True
            continue
        if in_header and line.startswith("+++ "):
            target = line[4:].rstrip("\t")
            if target == "/dev/null":
                old_side = True
            else:
                current = _strip_diff_prefix(target)
            continue
        if in_header and line.startswith("--- ") and current is None:
            source = line[4:].rstrip("\t")
            if source != "/dev/null":
                current = _strip_diff_prefix(source)
            continue
        match = _HUNK.match(line)
        if match is None or current is None:
            continue
        in_header = False
        old_start, old_count, new_start, new_count = (
            int(match.group(index) or 1) for index in range(1, 5)
        )
        if old_side:
            if old_count > 0:
                changed.setdefault(current, []).extend(range(old_start, old_start + old_count))
        elif new_count == 0:
            # The deletion sits between new lines new_start and new_start + 1.
            changed.setdefault(current, []).extend({max(1, new_start), new_start + 1})
        else:
            changed.setdefault(current, []).extend(range(new_start, new_start + new_count))
    return {path: sorted(set(lines)) for path, lines in changed.items()}


def _strip_diff_prefix(path: str) -> str:
    """The path behind git's ``a/`` or ``b/`` prefix."""
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path
