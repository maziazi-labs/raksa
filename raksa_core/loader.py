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

The ignore rules are read from the ``.gitignore`` files themselves, so the
loader behaves the same with and without a ``git`` binary.
"""

import ast
import os
from pathlib import Path
from typing import Any

import pathspec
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
        """YAML has no notion of a string: ``PORT: 8000`` is still a string here.

        A null value is rejected instead of becoming the string ``"None"``.
        """
        if not isinstance(value, dict):
            return value
        result: dict[str, str] = {}
        for key, item in value.items():
            if item is None:
                raise ValueError(f"{key} must not be null")
            if isinstance(item, bool):
                result[str(key)] = "true" if item else "false"
            elif isinstance(item, str):
                result[str(key)] = item
            else:
                result[str(key)] = str(item)
        return result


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
    """Parse and validate ``root/raksa.yaml``.

    The error messages never carry the content of the file: it may hold
    secrets (a tenant header, an API key) and those must not reach a log.
    """
    config_path = root / CONFIG_FILENAME
    if not config_path.is_file():
        return RaksaConfig()
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise LoaderError(f"{config_path} cannot be read") from None
    try:
        raw = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise LoaderError(f"{config_path} is not valid YAML: {_yaml_problem(exc)}") from None
    if raw is None:
        return RaksaConfig()
    if not isinstance(raw, dict):
        raise LoaderError(f"{config_path} must hold a mapping, got {type(raw).__name__}")
    try:
        return RaksaConfig.model_validate(raw)
    except ValidationError as exc:
        raise LoaderError(
            f"{config_path} is not a valid raksa config: {_config_problems(exc)}"
        ) from None


def _yaml_problem(error: yaml.YAMLError) -> str:
    """The safe part of a YAML error: the problem and where it is.

    The message of a YAML error quotes the offending line, which may hold a
    secret, so only the problem and the position are used.
    """
    problem = getattr(error, "problem", None) or type(error).__name__
    mark = getattr(error, "problem_mark", None)
    if mark is None:
        return str(problem)
    return f"{problem} (line {mark.line + 1}, column {mark.column + 1})"


def _config_problems(error: ValidationError) -> str:
    """The safe part of a validation error: the field and what is wrong.

    Pydantic quotes the value it rejected, so the values are left out.
    """
    problems = error.errors(include_input=False, include_url=False, include_context=False)
    return "; ".join(
        f"{'.'.join(str(part) for part in problem['loc'])}: {problem['msg']}"
        for problem in problems
    )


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
    ignored = _ignored_paths(root, sorted(collected))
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
                if _is_skipped(entry.name):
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


def _is_skipped(name: str) -> bool:
    """Whether a directory name is a virtual environment, a cache or hidden."""
    return name.startswith(".") or name in _SKIP_DIRECTORIES


def _follow_symlink(
    link: Path,
    root: Path,
    relative: str,
    collected: dict[str, Path],
    followed: set[Path],
) -> None:
    """Collect the target of a symlink, unless it leaves the root.

    The rules for hidden paths, virtual environments and caches apply to the
    resolved target too: a link must not smuggle a skipped path back in.
    """
    try:
        real = link.resolve()
    except OSError:
        return
    try:
        real.relative_to(root)
    except ValueError:
        # A symlink that leaves the root is never followed.
        return
    if _is_skipped(real.name):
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


def _ignored_paths(root: Path, relatives: list[str]) -> set[str]:
    """The paths under ``root`` that the ignore rules cover.

    The rules are read from the ``.gitignore`` files, so the result does not
    depend on a ``git`` binary being installed.
    """
    if not relatives:
        return set()
    spec = _ignore_spec(root)
    if spec is None:
        return set()
    return {relative for relative in relatives if _is_ignored(spec, relative)}


def _ignore_spec(root: Path) -> pathspec.PathSpec[Any] | None:
    """One specification that holds every ignore rule that applies to ``root``.

    The rules of a parent directory apply to the whole subtree, the rules of a
    nested directory only to that subtree. The rules are ordered from the
    shallowest to the deepest, because the last matching rule wins.
    """
    patterns: list[str] = []
    for base in _ignore_bases(root):
        for pattern in _read_ignore_file(base / ".gitignore"):
            converted = _to_root_relative(pattern, base, root)
            if converted is not None:
                patterns.append(converted)
    if not patterns:
        return None
    return pathspec.PathSpec.from_lines("gitignore", patterns)


def _ignore_bases(root: Path) -> list[Path]:
    """Every directory whose ``.gitignore`` applies to ``root``.

    The chain from the repository root down to ``root`` and every nested
    directory of ``root`` that holds a ``.gitignore``.
    """
    bases: list[Path] = []
    chain: list[Path] = []
    current = root
    while True:
        chain.append(current)
        if current == _repository_root(root):
            break
        parent = current.parent
        if parent == current:
            break
        current = parent
    bases.extend(reversed(chain))
    for directory in _nested_directories(root):
        if (directory / ".gitignore").is_file():
            bases.append(directory)
    return bases


def _repository_root(root: Path) -> Path:
    """The root of the repository ``root`` belongs to, or ``root`` itself."""
    current = root
    while True:
        if (current / ".git").exists():
            return current
        parent = current.parent
        if parent == current:
            return root
        current = parent


def _nested_directories(root: Path) -> list[Path]:
    """Every directory below ``root``, shallowest first."""
    directories: list[Path] = []
    for directory, subdirectories, _ in os.walk(root):
        current = Path(directory)
        for name in sorted(subdirectories):
            if _is_skipped(name):
                continue
            directories.append(current / name)
    return sorted(directories)


def _read_ignore_file(path: Path) -> list[str]:
    """The patterns of a ``.gitignore`` file, empty when there is none."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    return lines


def _to_root_relative(pattern: str, base: Path, root: Path) -> str | None:
    """A pattern of ``base/.gitignore`` as a pattern relative to ``root``.

    The pattern is handed to pathspec unchanged wherever possible: it already
    understands ``/``, a trailing ``/``, ``**`` and ``!``. Only a pattern of
    another directory needs its scope added.
    """
    negated = pattern.startswith("!")
    body = pattern[1:] if negated else pattern
    body = body.strip()
    if not body or body.startswith("#"):
        return None
    relation, prefix = _relation_of(base, root)
    if relation == "ancestor":
        if _is_anchored(body):
            # The pattern is anchored to the ancestor, so it only reaches the
            # files of the root when it points into it.
            stripped = body.lstrip("/")
            if not stripped.startswith(f"{prefix}/"):
                return None
            body = stripped[len(prefix) + 1 :]
    elif relation == "nested":
        # A nested directory only governs its own subtree.
        body = f"{prefix}/{body.lstrip('/')}" if _is_anchored(body) else f"{prefix}/**/{body}"
    return f"!{body}" if negated else body


def _is_anchored(body: str) -> bool:
    """Whether a gitignore pattern is anchored to the directory of its file.

    A pattern without a slash (a trailing slash does not count) matches at
    any depth below that directory; every other pattern is anchored to it.
    """
    return body.startswith("/") or "/" in body.rstrip("/")


def _relation_of(base: Path, root: Path) -> tuple[str, str]:
    """How ``base`` relates to ``root``: the root itself, above it or below it.

    The prefix is the path of ``base`` inside ``root`` when ``base`` is below
    it, and the path of ``root`` inside ``base`` when ``base`` is above it.
    """
    if base == root:
        return "root", ""
    try:
        return "nested", base.relative_to(root).as_posix()
    except ValueError:
        pass
    try:
        return "ancestor", root.relative_to(base).as_posix()
    except ValueError:
        return "root", ""


def _is_ignored(spec: pathspec.PathSpec[Any], relative: str) -> bool:
    """Whether the ignore rules cover ``relative``.

    A file is ignored when one of its parent directories is ignored: git
    does not bring a file back once its directory is excluded. The parent
    directories are tested with a trailing slash, because a rule like
    ``build/`` only matches a directory.
    """
    parts = relative.split("/")
    parents = ("/".join(parts[:index]) + "/" for index in range(1, len(parts)))
    return spec.match_file(relative) or any(spec.match_file(parent) for parent in parents)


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
        if relative.endswith(".py") and _creates_fastapi(content)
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


def _creates_fastapi(source: str) -> bool:
    """Whether the source creates a ``FastAPI()``.

    The code is parsed, so a comment or a docstring that mentions
    ``FastAPI()`` does not make a file an entry candidate.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if isinstance(function, ast.Name) and function.id == "FastAPI":
            return True
        if isinstance(function, ast.Attribute) and function.attr == "FastAPI":
            return True
    return False
