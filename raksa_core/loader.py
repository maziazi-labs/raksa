"""Turn a file or a directory into a `TargetBundle`.

The CLI, the MCP server and the REST API all need the same answer to two
questions: which files belong to the target, and which one starts the app.
This module is that single answer, so the three front ends cannot drift apart.

Rules (from the issue):

* a single ``.py`` file is a one-file bundle, a directory is read recursively;
* the entry file is ``raksa.yaml``'s ``entry`` when it is given, else the only
  file that creates a ``FastAPI()``, else ``main.py`` or ``app.py``;
  ambiguity is an error that lists the candidates;
* virtual environments, caches, hidden paths, binary files and everything git
  ignores are skipped;
* symlinks that leave the root are never followed and the total size is
  limited (1 MB by default, which is what the CLI uses).
"""

import os
import re
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from raksa_core.schemas import HttpRequestSpec, TargetBundle

CONFIG_FILENAME = "raksa.yaml"
DEFAULT_MAX_TOTAL_BYTES = 1_048_576
"""1 MB: the default budget of the CLI."""

_TEXT_PROBE_BYTES = 8192
"""How much of a file is read to decide whether it is binary."""

_SKIP_DIRECTORIES = frozenset(
    {
        ".cache",
        ".mypy_cache",
        ".nox",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "env",
        "node_modules",
        "site-packages",
        "venv",
        "virtualenv",
    }
)
"""Virtual environments and caches: never part of a target bundle."""

_FASTAPI_PATTERN = re.compile(r"\bFastAPI\s*\(")
_FALLBACK_ENTRY_NAMES = ("main.py", "app.py")


class LoaderError(Exception):
    """The target could not be turned into a bundle.

    Raised for every rejected input: an unreadable path, a broken
    ``raksa.yaml``, an ambiguous entry file or a target that is too large.
    """


class RaksaConfig(BaseModel):
    """The optional ``raksa.yaml`` that sits next to the target."""

    model_config = ConfigDict(extra="forbid")

    entry: str | None = None
    """The entry file, relative to the root of the target."""

    env: dict[str, str] = Field(default_factory=dict)
    """Environment variables the sandbox needs to boot the app."""

    seed: str | None = None
    """The seed that makes a run reproducible."""

    smoke_requests: list[HttpRequestSpec] = Field(default_factory=list)
    """Requests that must keep working after a patch."""

    tenant_a_headers: dict[str, str] = Field(default_factory=dict)
    """Headers that identify the tenant the scan belongs to."""

    @field_validator("env", "tenant_a_headers", mode="before")
    @classmethod
    def _stringify_values(cls, value: Any) -> Any:
        """YAML has no notion of a string: ``PORT: 8000`` is still a string here."""
        if isinstance(value, dict):
            return {
                str(key): item if isinstance(item, str) else str(item)
                for key, item in value.items()
            }
        return value


def load_target(
    path: Path | str,
    *,
    max_total_bytes: int | None = DEFAULT_MAX_TOTAL_BYTES,
) -> TargetBundle:
    """Build the bundle of the target at ``path``.

    ``path`` is either a single ``.py`` file or a directory. The returned
    bundle holds the text of every file that belongs to the target, keyed by
    its POSIX path relative to the root of the target.
    """
    target = Path(path)
    if target.is_dir():
        return _load_directory(target, max_total_bytes=max_total_bytes)
    if target.is_file():
        return _load_file(target, max_total_bytes=max_total_bytes)
    raise LoaderError(f"{target} does not exist")


def load_config(path: Path | str) -> RaksaConfig:
    """Read the ``raksa.yaml`` of the target at ``path``.

    Returns an empty configuration when there is no ``raksa.yaml`` and raises
    a `LoaderError` when there is one that cannot be understood.
    """
    return _read_config(_root_of(Path(path)))


def _root_of(target: Path) -> Path:
    """The directory that holds the target: its parent for a single file."""
    if target.is_file():
        return target.parent.resolve()
    return target.resolve()


def _read_config(root: Path) -> RaksaConfig:
    """Parse and validate ``root/raksa.yaml``."""
    config_path = root / CONFIG_FILENAME
    if not config_path.is_file():
        return RaksaConfig()
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise LoaderError(f"{config_path} cannot be read: {exc}") from exc
    except yaml.YAMLError as exc:
        raise LoaderError(f"{config_path} is not valid YAML: {exc}") from exc
    if raw is None:
        return RaksaConfig()
    if not isinstance(raw, dict):
        raise LoaderError(f"{config_path} must hold a mapping, got {type(raw).__name__}")
    try:
        return RaksaConfig.model_validate(raw)
    except ValidationError as exc:
        raise LoaderError(f"{config_path} is not a valid raksa config: {exc}") from exc


def _load_file(target: Path, *, max_total_bytes: int | None) -> TargetBundle:
    """Build a one-file bundle."""
    if target.suffix != ".py":
        raise LoaderError(f"{target} is not a Python file")
    root = _root_of(target)
    config = _read_config(root)
    name = target.name
    if config.entry is not None and config.entry != name:
        raise LoaderError(
            f"{CONFIG_FILENAME} declares the entry file {config.entry!r}, "
            f"but the target is {name!r}"
        )
    content = _read_text(target)
    if content is None:
        raise LoaderError(f"{target} is not a text file")
    size = target.stat().st_size
    _check_size(size, max_total_bytes, name)
    return TargetBundle(files={name: content}, entry_file=name)


def _load_directory(root: Path, *, max_total_bytes: int | None) -> TargetBundle:
    """Build a bundle from every file that belongs to the directory."""
    root = root.resolve()
    config = _read_config(root)
    collected = _collect_files(root)
    ignored = _git_ignored(root, sorted(collected))
    files: dict[str, str] = {}
    total = 0
    for relative in sorted(collected):
        if relative in ignored:
            continue
        path = collected[relative]
        if relative == CONFIG_FILENAME:
            # The config may carry secrets (tenant headers). It is read, not shipped.
            continue
        size = path.stat().st_size
        if max_total_bytes is not None and total + size > max_total_bytes:
            if not _is_text(path):
                # A binary file that does not fit is skipped, not an error.
                continue
            raise LoaderError(
                f"{relative} does not fit in the limit of {max_total_bytes} bytes "
                f"(the target is over {total} bytes already)"
            )
        content = _read_text(path)
        if content is None:
            continue
        files[relative] = content
        total += size
    if not files:
        raise LoaderError(f"{root} holds no file that belongs to the target")
    entry_file = _detect_entry(files, config)
    return TargetBundle(files=files, entry_file=entry_file)


def _collect_files(root: Path) -> dict[str, Path]:
    """Every file under ``root`` that may belong to the target.

    Hidden paths, virtual environments and caches are skipped and a symlink
    that leaves ``root`` is never followed.
    """
    collected: dict[str, Path] = {}
    _walk(root, root, "", collected, set())
    return collected


def _walk(
    directory: Path,
    root: Path,
    prefix: str,
    collected: dict[str, Path],
    followed: set[Path],
) -> None:
    """Walk ``directory`` and collect the files below it."""
    try:
        entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
    except OSError:
        return
    for entry in entries:
        relative = f"{prefix}{entry.name}"
        try:
            if entry.is_symlink():
                _follow_symlink(Path(entry.path), root, relative, collected, followed)
                continue
            if entry.is_dir(follow_symlinks=False):
                if entry.name.startswith(".") or entry.name in _SKIP_DIRECTORIES:
                    continue
                _walk(Path(entry.path), root, f"{relative}/", collected, followed)
                continue
            if not entry.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        if entry.name.startswith("."):
            continue
        collected[relative] = Path(entry.path)


def _follow_symlink(
    link: Path,
    root: Path,
    relative: str,
    collected: dict[str, Path],
    followed: set[Path],
) -> None:
    """Collect the target of a symlink, unless it leaves the root."""
    try:
        real = link.resolve()
    except OSError:
        return
    try:
        real.relative_to(root)
    except ValueError:
        # A symlink that leaves the root is never followed.
        return
    if real.is_dir():
        if real in followed:
            return
        followed.add(real)
        _walk(real, root, f"{relative}/", collected, followed)
        followed.discard(real)
        return
    if real.is_file():
        collected[relative] = real


def _git_ignored(root: Path, relatives: list[str]) -> set[str]:
    """The paths under ``root`` that git ignores.

    Returns an empty set when git is unavailable or ``root`` is not a
    repository: an unknown ignore state is not a reason to drop a file.
    """
    if not relatives:
        return set()
    git = shutil.which("git")
    if git is None:
        return set()
    payload = "\0".join(relatives).encode("utf-8")
    try:
        result = subprocess.run(  # noqa: S603  # nosec B603
            [git, "-C", str(root), "check-ignore", "--stdin", "-z"],
            input=payload,
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if result.returncode not in (0, 1):
        return set()
    return {path for path in result.stdout.decode("utf-8", "replace").split("\0") if path}


def _read_text(path: Path) -> str | None:
    """The content of ``path``, or ``None`` when it is not a text file."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:_TEXT_PROBE_BYTES]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _is_text(path: Path) -> bool:
    """Whether the first bytes of ``path`` look like text."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(_TEXT_PROBE_BYTES)
    except OSError:
        return False
    if b"\x00" in chunk:
        return False
    try:
        chunk.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _check_size(size: int, max_total_bytes: int | None, relative: str) -> None:
    """Fail when a file does not fit in its budget."""
    if max_total_bytes is None or size <= max_total_bytes:
        return
    raise LoaderError(f"{relative} is {size} bytes, over the limit of {max_total_bytes} bytes")


def _detect_entry(files: dict[str, str], config: RaksaConfig) -> str:
    """The file that starts the app.

    ``raksa.yaml`` wins, then the only file that creates a ``FastAPI()``,
    then ``main.py`` or ``app.py``. More than one candidate is an error that
    lists the candidates.
    """
    if config.entry is not None:
        if config.entry not in files:
            raise LoaderError(
                f"{CONFIG_FILENAME} declares the entry file {config.entry!r}, "
                f"which is not part of the target"
            )
        return config.entry

    candidates = sorted(
        relative
        for relative, content in files.items()
        if relative.endswith(".py") and _FASTAPI_PATTERN.search(content)
    )
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        raise LoaderError(
            f"the entry file is ambiguous: {', '.join(candidates)} all create a FastAPI()"
        )

    fallbacks = [name for name in _FALLBACK_ENTRY_NAMES if name in files]
    if len(fallbacks) == 1:
        return fallbacks[0]
    if len(fallbacks) > 1:
        raise LoaderError(f"the entry file is ambiguous: {', '.join(fallbacks)} are both present")
    raise LoaderError(
        "no entry file found: no file creates a FastAPI() and neither "
        f"{' nor '.join(_FALLBACK_ENTRY_NAMES)} is present"
    )
