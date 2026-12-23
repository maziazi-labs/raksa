"""Classify the imports of a target against what the sandbox image provides.

An import the sandbox cannot satisfy must be reported in milliseconds, with a
clear reason, instead of crashing the target inside the virtual machine.

The rules (from the issue):

* every import is classified as a standard library module, a local module of
  the target, a module the sandbox image provides, or a missing one;
* the allowlist is one constant, shared with the sandbox image, so the scanner
  and the image can never disagree about what the sandbox can satisfy;
* an import inside ``try``/``except ImportError`` or under ``if TYPE_CHECKING``
  is optional: the target already handles its absence, so the sandbox need not
  have it. A handler that re-raises is not a handler that handles it;
* ``StaticScanResult.missing_deps`` holds distribution names (``jwt`` is
  ``pyjwt``), so a report says what has to be installed.

The source of a target is hostile input: a file that cannot be parsed, or
that is nested too deeply to be walked, is skipped instead of ending the
scan.
"""

import ast
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

ImportKind = Literal["stdlib", "local", "allowed", "missing"]
"""What the sandbox can do with one import."""

SANDBOX_MODULES: frozenset[str] = frozenset(
    {
        "fastapi",
        "starlette",
        "uvicorn",
        "pydantic",
        "httpx",
        "jwt",
        "multipart",
        "sqlalchemy",
        "aiosqlite",
    }
)
"""The modules the sandbox image provides.

The image installs exactly the distributions of these modules, so this
constant is the single answer to "what can the sandbox satisfy?".
"""

DISTRIBUTION_NAMES: Mapping[str, str] = MappingProxyType(
    {
        "jwt": "pyjwt",
        "multipart": "python-multipart",
        "yaml": "pyyaml",
        "PIL": "pillow",
        "cv2": "opencv-python",
        "sklearn": "scikit-learn",
        "bs4": "beautifulsoup4",
        "dotenv": "python-dotenv",
        "dateutil": "python-dateutil",
        "serial": "pyserial",
        "attr": "attrs",
    }
)
"""Import names whose distribution is spelled differently.

Every other module is distributed under its own name.
"""

_IMPORT_ERRORS = frozenset({"ImportError", "ModuleNotFoundError"})
"""The errors that mean "the module is not installed"."""


@dataclass(frozen=True, slots=True)
class ImportInfo:
    """One import statement found in the target."""

    module: str
    """The module the import names, as written: ``fastapi.routing`` for
    ``import fastapi.routing``."""

    package: str
    """The top-level package of the import: ``fastapi``. Empty for a relative import."""

    kind: ImportKind
    """What the sandbox can do with the import."""

    file: str
    """The file of the target the import is in."""

    line: int
    """The line the import is on."""

    optional: bool
    """The target handles the absence of the module, so the sandbox need not have it."""


def classify_imports(files: Mapping[str, str]) -> list[ImportInfo]:
    """Every import of the target, classified.

    ``files`` maps the path of a file of the target to its content, the way
    `TargetBundle.files` does. A file that does not parse, or that is nested
    too deeply to be walked, is skipped: a syntax error is another finding,
    not a crash.
    """
    local = _local_packages(files)
    found: list[ImportInfo] = []
    for path in sorted(files):
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(files[path])
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            # A file that is nested too deeply raises instead of parsing:
            # RecursionError while the parser recurses, MemoryError while the
            # tree is turned into an ast. Both mean the same thing here.
            continue
        collector = _ImportCollector(path, local)
        try:
            collector.visit(tree)
        except (RecursionError, MemoryError):
            # The file is nested too deeply to be walked. The other files of
            # the target are still scanned.
            continue
        found.extend(collector.imports)
    return found


def missing_dependencies(imports: Iterable[ImportInfo]) -> list[str]:
    """The distributions the sandbox image cannot satisfy.

    These names fill `StaticScanResult.missing_deps`: a distribution name, the
    way the image installs it, so a report says what has to be installed
    (``jwt`` is ``pyjwt``). An optional import is not missing: the target
    already handles its absence.
    """
    names = {
        distribution_name(info.package)
        for info in imports
        if info.kind == "missing" and not info.optional
    }
    return sorted(names)


def distribution_name(module: str) -> str:
    """The distribution that provides ``module``."""
    return DISTRIBUTION_NAMES.get(module, module)


def sandbox_requirements() -> list[str]:
    """The distributions the sandbox image installs.

    The image installs exactly this list, so the scanner and the image can
    never disagree about what the sandbox can satisfy.
    """
    return sorted({distribution_name(module) for module in SANDBOX_MODULES})


def _local_packages(files: Mapping[str, str]) -> frozenset[str]:
    """The top-level packages the target provides itself.

    A package is local when the bundle holds a directory or a module with
    that name at its root: ``app/db.py`` provides the package ``app``. The
    directory that ends up on the import path of the sandbox is decided when
    the target is booted, so a layout the bundle does not name, such as a
    ``src/`` root, is reported as missing rather than guessed.
    """
    packages: set[str] = set()
    for path in files:
        if not path.endswith(".py"):
            continue
        parts = path.split("/")
        if parts[-1] == "__init__.py":
            parts = parts[:-1]
        else:
            parts[-1] = parts[-1][: -len(".py")]
        if parts and parts[0]:
            packages.add(parts[0])
    return frozenset(packages)


def _classify(package: str, local: frozenset[str]) -> ImportKind:
    """Classify one top-level package.

    The order is the order of the issue: the standard library first, then the
    modules of the target, then the modules the sandbox image provides.
    """
    if package in sys.stdlib_module_names:
        return "stdlib"
    if package in local:
        return "local"
    if package in SANDBOX_MODULES:
        return "allowed"
    return "missing"


class _ImportCollector(ast.NodeVisitor):
    """Collect the imports of one file and mark the optional ones."""

    def __init__(self, path: str, local: frozenset[str]) -> None:
        self.path = path
        self.local = local
        self.optional_depth = 0
        self.imports: list[ImportInfo] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._record(alias.name, node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level:
            self._record_relative(node)
            return
        if node.module:
            self._record(node.module, node)

    def visit_Try(self, node: ast.Try) -> None:
        self._visit_try(node)

    def visit_TryStar(self, node: ast.TryStar) -> None:
        self._visit_try(node)

    def visit_If(self, node: ast.If) -> None:
        """Visit an if statement.

        The elif branches are walked in a loop instead of by recursion, so a
        target with thousands of them cannot exhaust the stack.
        """
        current = node
        while True:
            self._visit_body(current.body, optional=_is_type_checking(current.test))
            if len(current.orelse) == 1 and isinstance(current.orelse[0], ast.If):
                current = current.orelse[0]
                continue
            self._visit_body(current.orelse, optional=False)
            return

    def _visit_try(self, node: ast.Try | ast.TryStar) -> None:
        """Visit a try block: its body is optional when a handler catches the ImportError."""
        guarded = any(_handles_import_error(handler) for handler in node.handlers)
        self._visit_body(node.body, optional=guarded)
        for handler in node.handlers:
            self.visit(handler)
        self._visit_body(node.orelse, optional=False)
        self._visit_body(node.finalbody, optional=False)

    def _visit_body(self, body: Sequence[ast.stmt], *, optional: bool) -> None:
        if optional:
            self.optional_depth += 1
        for statement in body:
            self.visit(statement)
        if optional:
            self.optional_depth -= 1

    def _record(self, module: str, node: ast.stmt) -> None:
        """Record one absolute import."""
        package = module.split(".")[0]
        self.imports.append(
            ImportInfo(
                module=module,
                package=package,
                kind=_classify(package, self.local),
                file=self.path,
                line=node.lineno,
                optional=self.optional_depth > 0,
            )
        )

    def _record_relative(self, node: ast.ImportFrom) -> None:
        """Record one relative import: it always names a module of the target."""
        self.imports.append(
            ImportInfo(
                module="." * node.level + (node.module or ""),
                package="",
                kind="local",
                file=self.path,
                line=node.lineno,
                optional=self.optional_depth > 0,
            )
        )


def _handles_import_error(handler: ast.ExceptHandler) -> bool:
    """Whether the handler handles a missing module instead of crashing on it.

    Only an explicit ImportError counts. ``except Exception`` catches one too,
    but a target that hides every failure behind it does not handle a missing
    dependency, it hides it. A handler that re-raises does not handle it
    either: the target crashes on the missing module all the same.
    """
    if handler.type is None:
        return False
    if not any(name in _IMPORT_ERRORS for name in _exception_names(handler.type)):
        return False
    return not _reraises(handler)


def _reraises(handler: ast.ExceptHandler) -> bool:
    """Whether the handler raises again.

    The body of a nested function is not walked: a function that is defined
    there is not called by the handler.
    """
    return _raises_in(handler.body)


def _raises_in(body: Sequence[ast.stmt]) -> bool:
    """Whether one of the statements raises."""
    for statement in body:
        if isinstance(statement, ast.Raise):
            return True
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for child in ast.iter_child_nodes(statement):
            if isinstance(child, ast.stmt) and _raises_in([child]):
                return True
    return False


def _exception_names(node: ast.expr) -> set[str]:
    """The names of the exceptions a handler catches."""
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, ast.Attribute):
        return {node.attr}
    if isinstance(node, ast.Tuple):
        names: set[str] = set()
        for element in node.elts:
            names |= _exception_names(element)
        return names
    return set()


def _is_type_checking(test: ast.expr) -> bool:
    """Whether the test is the TYPE_CHECKING flag."""
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False
