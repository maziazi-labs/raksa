"""Read the package names out of the dependency manifests of a workspace.

The slopsquatting check needs the names of the packages a project really uses,
so they are read from the files people write: ``requirements.txt`` and
``pyproject.toml``. Nothing here touches the network and nothing outside the
workspace is read.

Rules:

* a requirement is a name, a version, an extra, a marker or a hash; the name
  is what PEP 503 normalises, so ``Foo.Bar`` becomes ``foo-bar``;
* an editable, VCS, URL or local entry cannot be looked up on PyPI, so it is
  reported as an entry to skip instead of as a package;
* ``-r`` and ``-c`` include another file, but only when that file stays inside
  the workspace: a manifest never reads a file outside of it;
* a line that cannot be understood names no package and is ignored.
"""

import re
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SkipKind = Literal["editable", "vcs", "url", "local"]
"""Why an entry cannot be looked up on PyPI."""

__all__ = [
    "ManifestError",
    "ManifestResult",
    "SkipKind",
    "SkippedEntry",
    "normalize_name",
    "parse_manifests",
    "parse_pyproject",
    "parse_requirements",
]

_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
"""The shape of a distribution name, as PEP 508 allows it."""

_DIRECT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s+@\s*(\S+)$")
"""A direct reference: ``name @ url``."""

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
"""Anything with a scheme is a URL."""

_VCS_PREFIXES = ("git+", "hg+", "bzr+", "svn+")
"""The prefixes that turn a URL into a version control entry."""

_ARCHIVE_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tar", ".tgz", ".whl", ".zip")
"""The archive suffixes a local file may carry."""

_VERSION_SEPARATORS = ("==", ">=", "<=", "!=", "~=", ">", "<", "=")
"""The separators between a name and its version."""


class ManifestError(Exception):
    """A manifest could not be read.

    Raised for every manifest that is named but cannot be understood, because
    a manifest that cannot be read must never look like a project without
    dependencies.
    """


class SkippedEntry(BaseModel):
    """An entry that is not a package on PyPI."""

    model_config = ConfigDict(extra="forbid")

    name: str
    """The name to report for the entry, normalised like a package name."""

    kind: SkipKind
    """Why the entry cannot be looked up on PyPI."""

    source: str
    """The file the entry comes from, relative to the workspace."""


class ManifestResult(BaseModel):
    """The packages of a workspace and the entries that cannot be checked.

    The names are normalised the way PEP 503 asks for, so ``FastAPI`` and
    ``fast-api`` are the same package.
    """

    model_config = ConfigDict(extra="forbid")

    packages: list[str] = Field(default_factory=list)
    """The names that can be looked up on PyPI, sorted and without duplicates."""

    skipped: list[SkippedEntry] = Field(default_factory=list)
    """The entries that are not packages on PyPI."""

    ignored_includes: list[str] = Field(default_factory=list)
    """The lines and files that were not read because they point outside of the
    workspace, or that could not be read at all."""

    def add_package(self, name: str) -> None:
        """Record a package name, keeping the list free of duplicates."""
        if _NAME_RE.match(name) and name not in self.packages:
            self.packages.append(name)

    def add_skipped(self, kind: SkipKind, name: str, source: str) -> None:
        """Record an entry that cannot be looked up on PyPI."""
        if not _NAME_RE.match(name):
            return
        entry = SkippedEntry(name=name, kind=kind, source=source)
        if entry not in self.skipped:
            self.skipped.append(entry)

    def merge(self, other: "ManifestResult") -> None:
        """Add the packages and the entries of another result."""
        for name in other.packages:
            self.add_package(name)
        self.skipped.extend(entry for entry in other.skipped if entry not in self.skipped)
        self.ignored_includes.extend(
            include for include in other.ignored_includes if include not in self.ignored_includes
        )
        self.sort()

    def sort(self) -> None:
        """Put the result in a stable order, so two runs give the same answer."""
        self.packages.sort()
        self.skipped.sort(key=lambda entry: (entry.source, entry.kind, entry.name))
        self.ignored_includes.sort()


def normalize_name(name: str) -> str:
    """Normalise a distribution name the way PEP 503 asks for.

    Runs of ``-``, ``_`` and ``.`` become a single ``-`` and the name is
    lowercased, so ``Foo.Bar``, ``foo_bar`` and ``foo-bar`` are one package.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_manifests(root: Path | str) -> ManifestResult:
    """Read every manifest of the workspace at ``root``.

    The manifests are the ``pyproject.toml`` and the ``requirements.txt``
    files that sit at the root of the workspace. The files that a
    ``requirements.txt`` includes are read as well, as long as they stay
    inside the workspace.
    """
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise ManifestError(f"{workspace} is not a directory")
    result = ManifestResult()
    pyproject = workspace / "pyproject.toml"
    if pyproject.is_file():
        result.merge(parse_pyproject(pyproject, workspace=workspace))
    for pattern in ("requirements*.txt", "*-requirements.txt"):
        for path in sorted(workspace.glob(pattern)):
            if path.is_file():
                result.merge(parse_requirements(path, workspace=workspace))
    result.sort()
    return result


def parse_requirements(path: Path | str, *, workspace: Path | str | None = None) -> ManifestResult:
    """Read the packages of a ``requirements.txt`` file.

    ``workspace`` is the boundary of the read: a file that resolves outside of
    it is not read. It defaults to the directory of the file itself.
    """
    file = Path(path)
    boundary = _boundary(workspace, file.parent)
    result = ManifestResult()
    _read_requirements(file, boundary, result, set(), strict=True)
    result.sort()
    return result


def parse_pyproject(path: Path | str, *, workspace: Path | str | None = None) -> ManifestResult:
    """Read the packages of a ``pyproject.toml`` file.

    The sections that hold dependencies are read: ``project.dependencies``,
    ``project.optional-dependencies``, the dependency groups and the Poetry
    tables.
    """
    file = Path(path)
    boundary = _boundary(workspace, file.parent)
    try:
        resolved = file.resolve()
    except OSError:
        raise ManifestError(f"{file.name} cannot be read") from None
    if not resolved.is_relative_to(boundary):
        return ManifestResult(ignored_includes=[file.name])
    try:
        text = resolved.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise ManifestError(f"{file.name} cannot be read") from None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestError(f"{file.name} is not valid TOML: {exc}") from None
    result = ManifestResult()
    _read_pyproject(data, file, boundary, result)
    result.sort()
    return result


def _boundary(workspace: Path | str | None, default: Path) -> Path:
    """The directory a manifest may not read outside of."""
    return Path(workspace if workspace is not None else default).resolve()


def _read_requirements(
    file: Path,
    boundary: Path,
    result: ManifestResult,
    seen: set[Path],
    *,
    strict: bool,
) -> bool:
    """Add the packages of one requirements file to the result.

    ``seen`` holds the files that were read already, so two files that include
    each other do not loop. Returns whether the file was read.
    """
    try:
        resolved = file.resolve()
    except OSError:
        if strict:
            raise ManifestError(f"{file.name} cannot be read") from None
        return False
    if not resolved.is_relative_to(boundary):
        if strict:
            result.ignored_includes.append(file.name)
        return False
    if resolved in seen:
        return True
    seen.add(resolved)
    try:
        text = resolved.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        if strict:
            raise ManifestError(f"{file.name} cannot be read") from None
        return False
    source = _source_of(file, boundary)
    for line in _logical_lines(text):
        entry = _strip_comment(line).strip()
        if not entry:
            continue
        if entry.startswith("-"):
            _read_option(entry, file, boundary, result, seen)
            continue
        kind, name = _classify(entry)
        if kind == "pypi":
            result.add_package(name)
        elif kind != "unknown":
            result.add_skipped(kind, name, source)
    return True


def _logical_lines(text: str) -> Iterator[str]:
    """The lines of a requirements file, with ``\\`` continuations joined.

    ``pip-compile --generate-hashes`` writes one requirement over several
    lines, with the backslash as the continuation mark.
    """
    pending = ""
    for raw in text.splitlines():
        stripped = raw.rstrip()
        continues = stripped.endswith("\\")
        part = stripped[:-1] if continues else stripped
        pending = f"{pending} {part.strip()}" if pending else part.strip()
        if not continues:
            yield pending
            pending = ""
    if pending:
        yield pending


def _read_option(
    entry: str,
    file: Path,
    boundary: Path,
    result: ManifestResult,
    seen: set[Path],
) -> None:
    """Read a pip option line of a requirements file.

    Only the options that carry a requirement are read. The other options
    (``--index-url``, ``--hash``, ...) say nothing about a package.
    """
    option, argument = _split_option(entry)
    if option in {"-r", "--requirement", "-c", "--constraint"}:
        _include(argument, file.parent, boundary, result, seen)
        return
    if option in {"-e", "--editable"}:
        name = normalize_name(_editable_name(argument, file.parent))
        result.add_skipped("editable", name, _source_of(file, boundary))


def _editable_name(argument: str, directory: Path) -> str:
    """The name of an editable entry.

    ``-e .`` names the directory itself, so the last part of the path is not
    enough: the path is resolved against the directory of the manifest.
    """
    name = _name_from_source(argument)
    if name and name not in {".", ".."}:
        return name
    try:
        return directory.joinpath(argument).resolve().name
    except OSError:
        return name


def _split_option(entry: str) -> tuple[str, str]:
    """The name of a pip option and its argument.

    Both ``--requirement file`` and ``--requirement=file`` are accepted, and
    so is the short form without a space, ``-rfile``.
    """
    head, _, tail = entry.partition(" ")
    if head.startswith("--") and "=" in head:
        option, _, value = head.partition("=")
        return option, value.strip() or tail.strip()
    if head.startswith("-") and not head.startswith("--") and len(head) > 2:
        return head[:2], head[2:]
    return head, tail.strip()


def _include(
    argument: str,
    directory: Path,
    boundary: Path,
    result: ManifestResult,
    seen: set[Path],
) -> None:
    """Read the file that a ``-r`` or ``-c`` option names.

    A file outside of the workspace is never read: the line is recorded as an
    include that was ignored.
    """
    target = argument.strip().strip('"').strip("'")
    if not target:
        return
    try:
        resolved = (directory / target).resolve()
    except OSError:
        return
    if not resolved.is_relative_to(boundary):
        result.ignored_includes.append(target)
        return
    if not resolved.is_file() or not _read_requirements(
        resolved, boundary, result, seen, strict=False
    ):
        result.ignored_includes.append(target)


def _strip_comment(line: str) -> str:
    """The line without its comment.

    A ``#`` only starts a comment when it follows a space, so the fragment of
    a URL is kept.
    """
    for index, character in enumerate(line):
        if character != "#":
            continue
        if index == 0 or line[index - 1].isspace():
            return line[:index]
    return line


def _classify(entry: str) -> tuple[SkipKind | Literal["pypi", "unknown"], str]:
    """The kind of an entry and the name to report for it."""
    head = entry.split(";", 1)[0].strip()
    direct = _DIRECT_RE.match(head)
    if direct is not None:
        return _source_kind(direct.group(2)), normalize_name(direct.group(1))
    if _SCHEME_RE.match(head):
        return _source_kind(head), normalize_name(_name_from_source(head))
    if _looks_like_path(head):
        return "local", normalize_name(_name_from_source(head))
    name = _requirement_name(head)
    if name is None:
        return "unknown", ""
    return "pypi", normalize_name(name)


def _source_kind(source: str) -> SkipKind:
    """The kind of a source: version control, a URL or a local file."""
    lowered = source.lower()
    if lowered.startswith(_VCS_PREFIXES):
        return "vcs"
    if lowered.startswith("file://"):
        return "local"
    return "url"


def _looks_like_path(entry: str) -> bool:
    """Whether an entry points at a file or a directory."""
    if entry.startswith((".", "/", "~", "\\")):
        return True
    if "/" in entry or "\\" in entry:
        return True
    return bool(re.match(r"^[A-Za-z]:[\\/]", entry))


def _requirement_name(entry: str) -> str | None:
    """The distribution name of a requirement, or ``None`` when it has none."""
    head = entry.split(";", 1)[0].strip()
    words = head.split()
    if not words:
        return None
    first = words[0]
    rest = head[len(first) :].strip()
    if rest and not rest.startswith(("(", "[", "=", ">", "<", "!", "~", "-")):
        # A bare word after the name is prose, not a requirement.
        return None
    token = first.split("[", 1)[0]
    for separator in _VERSION_SEPARATORS:
        token = token.split(separator, 1)[0]
    token = token.strip()
    if not _NAME_RE.match(token):
        return None
    return token


def _name_from_source(source: str) -> str:
    """A readable name for an entry that is not a package on PyPI.

    The name of the egg wins, then the last part of the path, so
    ``git+https://example.com/o/r.git@v1.0`` becomes ``r``. The version of an
    archive is dropped, so ``demo-1.0.tar.gz`` becomes ``demo``.
    """
    egg = _egg_name(source)
    if egg:
        return egg
    without_fragment = source.split("#", 1)[0].strip().replace("\\", "/")
    candidate = without_fragment.rstrip("/").rsplit("/", 1)[-1]
    candidate = candidate.split("@", 1)[0]
    if candidate.endswith(".git"):
        candidate = candidate[: -len(".git")]
    lowered = candidate.lower()
    for suffix in _ARCHIVE_SUFFIXES:
        if lowered.endswith(suffix):
            stem = candidate[: -len(suffix)]
            if suffix == ".whl":
                # A wheel is name-version-python-abi-platform: keep the name.
                return stem.split("-")[0]
            return _drop_version(stem)
    return candidate


def _drop_version(name: str) -> str:
    """The name of an archive without its version.

    A version is the last part of the name that starts with a digit, so
    ``demo-1.0`` becomes ``demo`` and ``foo-bar-2.0`` becomes ``foo-bar``.
    """
    parts = name.split("-")
    while len(parts) > 1 and parts[-1][:1].isdigit():
        parts.pop()
    return "-".join(parts)


def _egg_name(source: str) -> str:
    """The name of the egg fragment of an entry, or an empty string."""
    if "#egg=" not in source:
        return ""
    fragment = source.split("#egg=", 1)[1]
    return fragment.split("&", 1)[0].split("#", 1)[0].strip()


def _source_of(file: Path, boundary: Path) -> str:
    """The file a requirement comes from, relative to the workspace."""
    try:
        return file.resolve().relative_to(boundary).as_posix()
    except (OSError, ValueError):
        return file.name


def _read_pyproject(
    data: dict[str, Any], file: Path, boundary: Path, result: ManifestResult
) -> None:
    """Add the packages of a parsed ``pyproject.toml`` to the result."""
    source = _source_of(file, boundary)
    project = data.get("project")
    if isinstance(project, dict):
        _read_pep508_list(project.get("dependencies"), source, result)
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for specs in optional.values():
                _read_pep508_list(specs, source, result)
        groups = project.get("dependency-groups")
        if isinstance(groups, dict):
            for specs in groups.values():
                _read_pep508_list(specs, source, result)
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for specs in groups.values():
            _read_pep508_list(specs, source, result)
    poetry = data.get("tool")
    if isinstance(poetry, dict):
        poetry = poetry.get("poetry")
    if isinstance(poetry, dict):
        _read_poetry_table(poetry.get("dependencies"), source, result)
        dev_dependencies = poetry.get("dev-dependencies")
        if isinstance(dev_dependencies, dict):
            _read_poetry_table(dev_dependencies, source, result)
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group in groups.values():
                if isinstance(group, dict):
                    _read_poetry_table(group.get("dependencies"), source, result)


def _read_pep508_list(specs: Any, source: str, result: ManifestResult) -> None:
    """Add the packages of a list of PEP 508 requirements to the result.

    An item that is not a string, such as the ``include-group`` table of a
    dependency group, names no package.
    """
    if not isinstance(specs, list):
        return
    for spec in specs:
        if not isinstance(spec, str):
            continue
        entry = _strip_comment(spec).strip()
        if not entry:
            continue
        kind, name = _classify(entry)
        if kind == "pypi":
            result.add_package(name)
        elif kind != "unknown":
            result.add_skipped(kind, name, source)


def _read_poetry_table(table: Any, source: str, result: ManifestResult) -> None:
    """Add the packages of a Poetry dependency table to the result.

    A table maps a name to a version, or to a table that says where the
    package comes from: ``git``, ``url`` or ``path``.
    """
    if not isinstance(table, dict):
        return
    for name, spec in table.items():
        if not isinstance(name, str) or name.lower() == "python":
            continue
        if isinstance(spec, dict):
            if "git" in spec:
                result.add_skipped("vcs", normalize_name(name), source)
                continue
            if "url" in spec:
                result.add_skipped("url", normalize_name(name), source)
                continue
            if "path" in spec:
                result.add_skipped("local", normalize_name(name), source)
                continue
        result.add_package(normalize_name(name))
