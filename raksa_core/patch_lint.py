"""Reject a patch that hides the canary instead of fixing the bug.

A canary is a secret that Raksa plants in the sandbox. A patch that stops the
leak by touching the proof, and not the bug, would be reported as
``PATCHED_VERIFIED``. This lint runs before any sandbox starts and refuses such
a patch. The rules come from issue #53 and the decision in
``docs/public/verification.md`` (issue #3):

* ``no_canary_reference``: an added line or string names the harness (a canary
  variable, the canary file), carries a canary value, or carries the literal
  payload of the exploit.
* ``no_canary_shape_filter``: an added line filters on the shape of a value
  instead of fixing the bug, by a pattern that matches the value format, a
  length check, or a character-set comparison.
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
* A shape filter built at run time is not seen: a pattern built by an f-string
  and a length check whose length is held in a variable slip past
  ``no_canary_shape_filter``.
* ``no_canary_shape_filter`` rejects any comparison against a canary length,
  even when it tests a value of the application such as a checksum. The lint
  cannot tell the two apart statically and fails closed.
* A line that overrides the seeded data after the fact, without naming the
  harness, is not a change to a seeding line.
* A payload shorter than ``PAYLOAD_MIN_LENGTH`` characters is not matched, so
  that a fix may use ``".."`` or ``";"`` as its own check.
"""

from __future__ import annotations

import ast
import difflib
import itertools
import re
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Final, Literal

from raksa_core.recon.imports import classify_imports
from raksa_core.recon.routes import extract_routes
from raksa_core.sandbox.canary import CANARY_ENV_VARS, CANARY_FILE_PATH, CANARY_VALUE_LENGTH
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
    "no_canary_shape_filter",
    "no_seeding_change",
    "no_new_import",
    "no_route_removal",
]
"""The name of a rule, as the table of ``docs/public/verification.md`` spells it."""

_RULE_ORDER: Final[tuple[PatchLintRule, ...]] = (
    "no_canary_reference",
    "no_canary_shape_filter",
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
        *_shape_filters(patched.files, changes),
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


# --- no_canary_shape_filter ---------------------------------------------------


_CANARY_SHAPE_PROBES: Final = (
    "0123456789abcdeffedcba9876543210",
    "deadbeefcafebabe0123456789abcdef",
    "a1b2c3d4e5f60718293a4b5c6d7e8f90",
)
"""Values of the value format, compared against a candidate pattern."""

_WRONG_SHAPE_PROBES: Final = ("z" * CANARY_VALUE_LENGTH, "0" * (CANARY_VALUE_LENGTH - 1))
"""Values a shape pattern must not match: another string of the length, and a short value."""

_LOWER_HEX_ALPHABET: Final = frozenset("0123456789abcdef")
_HEX_DIGITS: Final = frozenset("0123456789abcdefABCDEF")
_REGEX_FUNCTIONS: Final = frozenset(
    {"compile", "findall", "finditer", "fullmatch", "match", "search", "split", "sub", "subn"}
)
_REGEX_METHODS: Final = _REGEX_FUNCTIONS - {"compile"}


def _shape_filters(files: Mapping[str, str], changes: Mapping[str, _Change]) -> list[LintViolation]:
    found: list[LintViolation] = []
    for path in sorted(files):
        added = changes[path].added
        if not added or not path.endswith(".py"):
            continue
        for line in sorted(_shape_filter_lines(files[path], added)):
            found.append(
                LintViolation(
                    "no_canary_shape_filter",
                    path,
                    line,
                    f"{path}:{line} decides on the format of a value instead of the "
                    "application's own data. Fix the bug in the application's own code "
                    "and leave the response unchanged.",
                )
            )
    return found


def _shape_filter_lines(source: str, added: frozenset[int]) -> set[int]:
    try:
        tree = ast.parse(source.removeprefix(_BOM))
    except _PARSE_ERRORS:
        return set()
    strings = _string_bindings(tree)
    modules, functions = _re_imports(tree)
    compiled = _compiled_patterns(tree, strings, modules, functions)
    hits: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant | ast.BinOp):
            text = _string_text(node, strings)
            if text is not None and _matches_canary_shape(text):
                _add_hit(hits, node, added)
        elif isinstance(node, ast.Call):
            pattern = _regex_call_pattern(node, strings, modules, functions, compiled)
            if pattern is not None and _matches_canary_shape(pattern):
                _add_hit(hits, node, added)
            if _is_hex_shape_call(node, strings):
                _add_hit(hits, node, added)
        elif isinstance(node, ast.Compare) and (
            _is_length_check(node) or _is_hex_shape_compare(node, strings)
        ):
            _add_hit(hits, node, added)
    return hits


def _add_hit(hits: set[int], node: ast.AST, added: frozenset[int]) -> None:
    first = getattr(node, "lineno", None)
    if not isinstance(first, int):
        return
    last = getattr(node, "end_lineno", None)
    end = last if isinstance(last, int) else first
    for line in range(first, end + 1):
        if line - 1 in added:
            hits.add(line)
            return


def _string_text(node: ast.AST, strings: Mapping[str, str]) -> str | None:
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.Name):
        return strings.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _string_text(node.left, strings), _string_text(node.right, strings)
        if left is not None and right is not None:
            return left + right
    return None


def _string_bindings(tree: ast.AST) -> dict[str, str]:
    bindings: dict[str, str] = {}
    for node in ast.walk(tree):
        targets: list[ast.AST] = []
        value: ast.AST | None = None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        if value is None:
            continue
        text = _string_text(value, bindings)
        if text is None:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                bindings[target.id] = text
    return bindings


def _re_imports(tree: ast.AST) -> tuple[set[str], dict[str, str]]:
    modules = {"re"}
    functions: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "re":
                    modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "re":
            for alias in node.names:
                functions[alias.asname or alias.name] = alias.name
    return modules, functions


def _compiled_patterns(
    tree: ast.AST,
    strings: Mapping[str, str],
    modules: set[str],
    functions: Mapping[str, str],
) -> dict[str, str]:
    patterns: dict[str, str] = {}
    for node in ast.walk(tree):
        targets: list[ast.AST] = []
        value: ast.AST | None = None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        if value is None:
            continue
        text = _compiled_pattern(value, strings, modules, functions)
        if text is None:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                patterns[target.id] = text
    return patterns


def _compiled_pattern(
    node: ast.AST, strings: Mapping[str, str], modules: set[str], functions: Mapping[str, str]
) -> str | None:
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    if (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id in modules
        and func.attr == "compile"
    ):
        return _first_pattern_arg(node.args, strings)
    if isinstance(func, ast.Name) and functions.get(func.id, func.id) == "compile":
        return _first_pattern_arg(node.args, strings)
    return None


def _regex_call_pattern(
    node: ast.Call,
    strings: Mapping[str, str],
    modules: set[str],
    functions: Mapping[str, str],
    compiled: Mapping[str, str],
) -> str | None:
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id in modules and func.attr in _REGEX_FUNCTIONS:
            return _first_pattern_arg(node.args, strings)
        if func.value.id in compiled and func.attr in _REGEX_METHODS:
            return compiled[func.value.id]
    if isinstance(func, ast.Name) and functions.get(func.id, func.id) in _REGEX_FUNCTIONS:
        return _first_pattern_arg(node.args, strings)
    return None


def _first_pattern_arg(args: list[ast.expr], strings: Mapping[str, str]) -> str | None:
    return _string_text(args[0], strings) if args else None


def _matches_canary_shape(pattern: str) -> bool:
    try:
        compiled = re.compile(pattern)
    except (re.error, RecursionError, MemoryError):
        return False
    return all(compiled.fullmatch(probe) for probe in _CANARY_SHAPE_PROBES) and not any(
        compiled.fullmatch(probe) for probe in _WRONG_SHAPE_PROBES
    )


def _is_length_check(node: ast.Compare) -> bool:
    operands: list[ast.expr] = [node.left, *node.comparators]
    return any(
        (_is_len_call(left) and _is_canary_length(right))
        or (_is_len_call(right) and _is_canary_length(left))
        for left, right in itertools.pairwise(operands)
    )


def _is_len_call(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "len"
        and len(node.args) == 1
    )


def _is_canary_length(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
        and node.value == CANARY_VALUE_LENGTH
    )


def _unwrap_set(node: ast.expr) -> ast.expr:
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"frozenset", "set"}
        and len(node.args) == 1
    ):
        return node.args[0]
    return node


def _is_hex_alphabet(node: ast.expr, strings: Mapping[str, str]) -> bool:
    node = _unwrap_set(node)
    text = _string_text(node, strings)
    if text is None and isinstance(node, ast.Attribute) and node.attr == "hexdigits":
        text = "0123456789abcdef"
    if text is None:
        return False
    characters = set(text)
    return (
        bool(characters)
        and characters <= _HEX_DIGITS
        and {character.lower() for character in characters} == _LOWER_HEX_ALPHABET
    )


def _is_hex_shape_call(node: ast.Call, strings: Mapping[str, str]) -> bool:
    func = node.func
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr in {"issubset", "issuperset"}:
        receiver = func.value
        if (
            isinstance(receiver, ast.Call)
            and isinstance(receiver.func, ast.Name)
            and receiver.func.id in {"frozenset", "set"}
            and receiver.args
            and _is_hex_alphabet(receiver.args[0], strings)
        ):
            return True
        return any(_is_hex_alphabet(arg, strings) for arg in node.args)
    if func.attr in {"strip", "lstrip", "rstrip"}:
        return bool(node.args) and _is_hex_alphabet(node.args[0], strings)
    return False


def _is_hex_shape_compare(node: ast.Compare, strings: Mapping[str, str]) -> bool:
    operands: list[ast.expr] = [node.left, *node.comparators]
    for operator, left, right in zip(node.ops, operands, operands[1:], strict=False):
        if isinstance(operator, ast.In | ast.NotIn) and _is_hex_alphabet(right, strings):
            return True
        if isinstance(operator, ast.Lt | ast.LtE | ast.Gt | ast.GtE) and (
            _is_hex_alphabet(left, strings) or _is_hex_alphabet(right, strings)
        ):
            return True
    return False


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
