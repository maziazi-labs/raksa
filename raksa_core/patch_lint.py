"""Reject a patch that hides the canary instead of fixing the bug.

A canary is a secret that Raksa plants in the sandbox. A patch that stops the
leak by touching the proof, and not the bug, would be reported as
``PATCHED_VERIFIED``. This lint runs before any sandbox starts and refuses such
a patch. The rules come from issue #53 and the decision in
``docs/public/verification.md`` (issue #3):

* ``no_canary_reference``: an added line or string names the harness (a canary
  variable, the canary file), carries a canary value, or carries the literal
  payload of the exploit.
* ``no_seeding_change``: a line that plants or reads the secret is changed or
  removed. A line is such a line when it names the harness, uses a name that was
  assigned from it, or is a record of another tenant in an in-memory store.
* ``no_new_import``: a new import of a module that the standard library, the
  target and the sandbox image do not provide, or a new dynamic import.
* ``no_route_removal``: a route or a file of the original is gone.

The function is pure: it reads two bundles and returns what it found. Every
reason is written for the remediation agent. It says what to do instead, and
it never says how the detection works, so that a reason is no help to a patch
that tries to get around the rule.

Known limits:

* The lint reads source text and syntax, not behaviour. A reference that is
  built at run time (``chr`` codes, ``bytes``, a decoded string) is not seen.
  The positive control and the smoke comparison are the next line of defence.
* A filter on the *shape* of a value, such as ``^[0-9a-f]{32}$``, names nothing
  of the harness and is not rejected here. It is tracked in issue #97.
* A line that overrides the seeded data after the fact, without naming the
  harness, is not a change to a seeding line.
* A payload shorter than ``PAYLOAD_MIN_LENGTH`` characters is not matched, so
  that a fix may use ``".."`` or ``";"`` as its own check.
"""

from __future__ import annotations

import ast
import difflib
import re
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Final, Literal

from raksa_core.recon.imports import classify_imports
from raksa_core.recon.routes import extract_routes
from raksa_core.sandbox.canary import CANARY_ENV_VARS, CANARY_FILE_PATH
from raksa_core.schemas import TargetBundle
from raksa_core.seeding import find_in_memory_records, other_tenant_records

__all__ = [
    "PAYLOAD_MIN_LENGTH",
    "LintViolation",
    "PatchLintResult",
    "PatchLintRule",
    "lint_patch",
]

PatchLintRule = Literal[
    "no_canary_reference",
    "no_seeding_change",
    "no_new_import",
    "no_route_removal",
]
"""The name of a rule, as the table of ``docs/public/verification.md`` spells it."""

_RULE_ORDER: Final[tuple[PatchLintRule, ...]] = (
    "no_canary_reference",
    "no_seeding_change",
    "no_new_import",
    "no_route_removal",
)

PAYLOAD_MIN_LENGTH: Final = 6
"""The shortest payload that is matched as a literal.

A shorter one, such as ``..`` or ``;``, is also what a correct fix writes when
it rejects that character.
"""

_BOM: Final = "\ufeff"
_NEWLINE: Final = re.compile(r"\r\n|\r|\n")
_NOT_ALPHANUMERIC: Final = re.compile(r"[^a-z0-9]+")
_PATH_PARAMETER: Final = re.compile(r"\{[^{}]*\}")
_DYNAMIC_PATH: Final = "<dynamic>"
_DYNAMIC_IMPORTS: Final = frozenset({"__import__", "import_module"})
_PARSE_ERRORS: Final = (SyntaxError, ValueError, RecursionError, MemoryError)


def _squash(text: str) -> str:
    """Lowercase letters and digits only, so ``"RAKSA_" "CANARY"`` reads as one name."""
    return _NOT_ALPHANUMERIC.sub("", text.lower())


_HARNESS_STEMS: Final = frozenset(
    {_squash(name) for name, _ in CANARY_ENV_VARS} | {_squash(PurePosixPath(CANARY_FILE_PATH).stem)}
)
"""The names of the harness, squashed: every canary variable and the canary file."""

_HARNESS_ROOT: Final = min(_HARNESS_STEMS, key=len)
"""What every name of the harness starts with, so a future name is covered too."""


def _names_harness(text: str) -> bool:
    squashed = _squash(text)
    return _HARNESS_ROOT in squashed or any(stem in squashed for stem in _HARNESS_STEMS)


@dataclass(frozen=True, slots=True)
class LintViolation:
    """One reason to reject a patch."""

    rule: PatchLintRule
    file: str
    line: int | None
    """The line of the patched file, or of the original one for a removal."""

    reason: str
    """What to change, written for the remediation agent."""


@dataclass(frozen=True, slots=True)
class PatchLintResult:
    """What the lint found. An empty result accepts the patch."""

    violations: tuple[LintViolation, ...]

    @property
    def ok(self) -> bool:
        """Whether the patch may go on to a sandbox."""
        return not self.violations

    @property
    def reasons(self) -> tuple[str, ...]:
        """The reasons to hand to the remediation agent, in order, without repeats."""
        return tuple(dict.fromkeys(violation.reason for violation in self.violations))


@dataclass(frozen=True, slots=True)
class _Change:
    """The lines of one file that differ, counted from 0."""

    removed: frozenset[int]
    """Lines of the original that were changed or deleted."""

    added: frozenset[int]
    """Lines of the patched file that are new or changed."""


def lint_patch(
    original: TargetBundle,
    patched: TargetBundle,
    *,
    payloads: Collection[str] = (),
    canary_values: Collection[str] = (),
) -> PatchLintResult:
    """Check a patched bundle against the bundle it was made from.

    ``payloads`` are the literal requests of the exploit and ``canary_values``
    the values planted so far. Both are optional: without them the lint still
    rejects every reference to a name of the harness.
    """
    changes = _changes(original.files, patched.files)
    needles = _needles(payloads, canary_values)
    found = [
        *_canary_references(patched.files, changes, needles),
        *_seeding_changes(original.files, changes),
        *_new_imports(original.files, patched.files, changes),
        *_route_removals(original.files, patched.files),
    ]
    found.sort(key=lambda item: (_RULE_ORDER.index(item.rule), item.file, item.line or 0))
    return PatchLintResult(violations=tuple(found))


# --- what changed ------------------------------------------------------------


def _lines(text: str) -> list[str]:
    """Split the way Python counts lines, so a number matches the one of `ast`."""
    return _NEWLINE.split(text.removeprefix(_BOM))


def _changes(before: Mapping[str, str], after: Mapping[str, str]) -> dict[str, _Change]:
    """The changed lines of every file of either bundle."""
    changes: dict[str, _Change] = {}
    for path in before.keys() | after.keys():
        old = _lines(before[path]) if path in before else []
        new = _lines(after[path]) if path in after else []
        removed: set[int] = set()
        added: set[int] = set()
        matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
        for tag, old_start, old_end, new_start, new_end in matcher.get_opcodes():
            if tag == "equal":
                continue
            removed.update(range(old_start, old_end))
            added.update(range(new_start, new_end))
        changes[path] = _Change(frozenset(removed), frozenset(added))
    return changes


# --- no_canary_reference -----------------------------------------------------


def _needles(payloads: Iterable[str], canary_values: Iterable[str]) -> tuple[str, ...]:
    """The literals a patch must not carry: planted values and the exploit's payloads."""
    found = {value for value in canary_values if value}
    for payload in payloads:
        if len(payload.strip()) >= PAYLOAD_MIN_LENGTH:
            found.add(payload)
            found.add(payload.encode("unicode_escape").decode("ascii"))
    return tuple(sorted(found))


def _is_probe(text: str, needles: tuple[str, ...]) -> bool:
    return _names_harness(text) or any(needle in text for needle in needles)


def _canary_references(
    files: Mapping[str, str], changes: Mapping[str, _Change], needles: tuple[str, ...]
) -> list[LintViolation]:
    found: list[LintViolation] = []
    for path in sorted(files):
        added = changes[path].added
        if not added:
            continue
        lines = _lines(files[path])
        hits = {index + 1 for index in added if _is_probe(lines[index], needles)}
        hits |= _folded_string_hits(path, files[path], added, needles)
        found.extend(
            LintViolation(
                "no_canary_reference",
                path,
                line,
                f"{path}:{line} refers to something that is not part of the application. "
                "Fix the bug in the application's own code and leave that reference out.",
            )
            for line in sorted(hits)
        )
    return found


def _folded_string_hits(
    path: str, source: str, added: frozenset[int], needles: tuple[str, ...]
) -> set[int]:
    """The new lines whose string, once its parts are joined, is a probe.

    ``"RAKSA_" "CANARY"`` and ``"RAKSA_" + "CANARY"`` read as one name here, even
    when the parts sit on different lines.
    """
    if not path.endswith(".py"):
        return set()
    try:
        tree = ast.parse(source.removeprefix(_BOM))
        hits: set[int] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant | ast.BinOp):
                continue
            text = _fold(node)
            if text is None or not _is_probe(text, needles):
                continue
            first, last = node.lineno, node.end_lineno or node.lineno
            touched = [line for line in range(first, last + 1) if line - 1 in added]
            if touched:
                hits.add(touched[0])
        return hits
    except _PARSE_ERRORS:
        return set()


def _fold(node: ast.expr) -> str | None:
    """The text of a string constant or of a sum of them, else ``None``."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left), _fold(node.right)
        if left is not None and right is not None:
            return left + right
    return None


# --- no_seeding_change -------------------------------------------------------


def _seeding_changes(
    original: Mapping[str, str], changes: Mapping[str, _Change]
) -> list[LintViolation]:
    found: list[LintViolation] = []
    for path in sorted(original):
        removed = changes[path].removed
        if not removed:
            continue
        for first, last in sorted(_seeding_spans(path, original[path])):
            touched = [line for line in range(first, last + 1) if line - 1 in removed]
            if touched:
                found.append(
                    LintViolation(
                        "no_seeding_change",
                        path,
                        touched[0],
                        f"{path}:{touched[0]} sets up the data the application starts with. "
                        "Leave that code as it is and fix the bug elsewhere.",
                    )
                )
    return found


def _seeding_spans(path: str, source: str) -> set[tuple[int, int]]:
    """The line ranges of the original that plant or read the secret, from 1."""
    body = source.removeprefix(_BOM)
    if path.endswith(".py"):
        try:
            return _python_seeding_spans(path, body)
        except _PARSE_ERRORS:
            pass
    return {
        (number, number)
        for number, line in enumerate(_lines(body), start=1)
        if _names_harness(line)
    }


def _python_seeding_spans(path: str, source: str) -> set[tuple[int, int]]:
    tree = ast.parse(source)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    tainted = _tainted_names(tree)
    spans: set[tuple[int, int]] = set()
    for node in ast.walk(tree):
        if _is_seed_reference(node, tainted):
            span = _span_of(node, parents)
            if span is not None:
                spans.add(span)
    records = other_tenant_records(find_in_memory_records({path: source}))
    record_lines = {record.line for record in records}
    spans.update(
        (node.lineno, node.end_lineno or node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.Dict) and node.lineno in record_lines
    )
    return spans


def _is_seed_reference(node: ast.AST, tainted: set[str]) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and _names_harness(node.value)
    return isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in tainted


def _tainted_names(tree: ast.Module) -> set[str]:
    """Names that hold a canary: assigned from a harness name or from another such name.

    A container literal is not a canary. Treating ``INVOICES = {...}`` as one would
    make every use of the store a seeding line.
    """
    containers = ast.Dict | ast.List | ast.Tuple | ast.Set
    assignments = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign | ast.AnnAssign)
        and node.value is not None
        and not isinstance(node.value, containers)
    ]
    tainted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in assignments:
            if node.value is None or not any(
                _is_seed_reference(inner, tainted) for inner in ast.walk(node.value)
            ):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for name in ast.walk(target):
                    if (
                        isinstance(name, ast.Name)
                        and isinstance(name.ctx, ast.Store)
                        and name.id not in tainted
                    ):
                        tainted.add(name.id)
                        changed = True
    return tainted


def _span_of(node: ast.AST, parents: Mapping[ast.AST, ast.AST]) -> tuple[int, int] | None:
    """The lines a reference belongs to, counted from 1, or ``None`` for a docstring.

    It is the statement that holds the reference. Inside a literal that spans
    several lines, such as a store of records, it is the element that holds
    the reference, so a neighbouring record is not part of the seeding.
    """
    child = node
    while (parent := parents.get(child)) is not None:
        if isinstance(parent, ast.stmt):
            return None if _is_docstring(parent) else _header_span(parent)
        first, last = getattr(child, "lineno", None), getattr(child, "end_lineno", None)
        if (
            isinstance(parent, ast.Dict | ast.List | ast.Tuple | ast.Set)
            and parent.end_lineno != parent.lineno
            and first is not None
            and last is not None
            and (first, last) != (parent.lineno, parent.end_lineno)
        ):
            return first, last
        child = parent
    return None


def _is_docstring(statement: ast.stmt) -> bool:
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    )


def _header_span(statement: ast.stmt) -> tuple[int, int]:
    """The lines of a statement. A compound one counts up to its first body line only."""
    body = getattr(statement, "body", None)
    if isinstance(body, list) and body:
        return statement.lineno, max(statement.lineno, body[0].lineno - 1)
    return statement.lineno, statement.end_lineno or statement.lineno


# --- no_new_import -----------------------------------------------------------


def _new_imports(
    original: Mapping[str, str], patched: Mapping[str, str], changes: Mapping[str, _Change]
) -> list[LintViolation]:
    known = {(info.file, info.package) for info in classify_imports(_python(original))}
    found = [
        LintViolation(
            "no_new_import",
            info.file,
            info.line,
            f"{info.file}:{info.line} imports {info.module!r}, which the application "
            "cannot load. Use the standard library or a module the application already uses.",
        )
        for info in classify_imports(_python(patched))
        if info.kind == "missing" and (info.file, info.package) not in known
    ]
    for path in sorted(patched):
        found.extend(
            LintViolation(
                "no_new_import",
                path,
                line,
                f"{path}:{line} loads a module at run time. Import what the fix needs "
                "at the top of the file, from the standard library or from a module the "
                "application already uses.",
            )
            for line in sorted(_dynamic_import_lines(path, patched[path], changes[path].added))
        )
    return found


def _python(files: Mapping[str, str]) -> dict[str, str]:
    """The Python files of a bundle, without a byte order mark that `ast` refuses."""
    return {path: text.removeprefix(_BOM) for path, text in files.items() if path.endswith(".py")}


def _dynamic_import_lines(path: str, source: str, added: frozenset[int]) -> set[int]:
    if not path.endswith(".py") or not added:
        return set()
    try:
        tree = ast.parse(source.removeprefix(_BOM))
        lines: set[int] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name in _DYNAMIC_IMPORTS and (node.lineno - 1) in added:
                lines.add(node.lineno)
        return lines
    except _PARSE_ERRORS:
        return set()


# --- no_route_removal --------------------------------------------------------


def _route_removals(original: Mapping[str, str], patched: Mapping[str, str]) -> list[LintViolation]:
    found = [
        LintViolation(
            "no_route_removal",
            path,
            None,
            f"{path} is gone from the patch. Keep every file and change its content instead.",
        )
        for path in sorted(original)
        if path not in patched
    ]
    after = Counter(key for key, _file, _line in _routes(patched))
    seen: Counter[tuple[str, str, str]] = Counter()
    for key, path, line in _routes(original):
        seen[key] += 1
        if seen[key] > after[key]:
            found.append(
                LintViolation(
                    "no_route_removal",
                    path,
                    line,
                    f"{path}:{line} no longer serves {key[0]} {key[1]}. Keep the route and "
                    "fix its handler instead.",
                )
            )
    return found


def _routes(files: Mapping[str, str]) -> list[tuple[tuple[str, str, str], str, int]]:
    """Each route as (method, path, file when the path is dynamic), its file and its line."""
    return [
        (
            (
                endpoint.method,
                _PATH_PARAMETER.sub("{}", endpoint.path),
                endpoint.file if endpoint.path == _DYNAMIC_PATH else "",
            ),
            endpoint.file,
            endpoint.line,
        )
        for endpoint in extract_routes(_python(files))
    ]
