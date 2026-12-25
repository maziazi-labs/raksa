"""Stage 3: apply the edits of a model to the original source.

The model reads a redacted source, so the text it searches for exists only
there. The edit is therefore located in the redacted source and spliced into
the original one, line by line: every byte outside the edited lines, comments
included, stays what the developer wrote.

An edit is applied only when there is exactly one way to read it. Everything
else is a :class:`PatchError` that says which edit is wrong and why, so that
the model can correct it on the retry. Such an error travels back into a
prompt: it never quotes the original source, whose comments were redacted
because they may carry instructions.

A line ends at a newline, at a carriage return or at a carriage return
followed by a newline, as it does for the sanitizer and for Python. The diff
is the one exception: git knows only the newline.
"""

from __future__ import annotations

import ast
import difflib
import io
import itertools
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

from raksa_core.sanitizer import COMMENT_MARKER, SanitizerError, redact_comments_with_map
from raksa_core.schemas import SearchReplaceEdit, TargetBundle

__all__ = ["PatchError", "PatchErrorCode", "PatchResult", "apply_edits"]

PatchErrorCode = Literal[
    "UNKNOWN_FILE",
    "UNSUPPORTED_FILE",
    "REDACTED_COMMENT_IN_REPLACE",
    "SEARCH_NOT_FOUND",
    "SEARCH_AMBIGUOUS",
    "PARTIAL_LINE",
    "OVERLAPPING_EDITS",
    "INVALID_SYNTAX",
    "NO_CHANGE",
]

#: The part of the comment marker that no replacement may carry.
_MARKER: Final = COMMENT_MARKER.removeprefix("# ")

#: Python skips a byte order mark in a file, but `ast.parse` refuses it in a string.
_BOM: Final = "\ufeff"

#: The characters git does not write as they are in a file name.
_QUOTED_CHARS: Final = re.compile(r'["\\\x00-\x1f\x7f]')


class PatchError(Exception):
    """The edits could not be applied. Nothing was changed.

    The message is safe to send to the model.
    """

    def __init__(
        self,
        code: PatchErrorCode,
        message: str,
        *,
        file_path: str | None = None,
        edit_index: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.file_path = file_path
        self.edit_index = edit_index
        """The position of the edit in the proposal, counted from 0."""


@dataclass(frozen=True)
class PatchResult:
    """The patched target and the diff that leads to it."""

    bundle: TargetBundle
    """The target with the edits applied.

    ``changed_lines`` is ``None``: it numbers the lines of the original.
    """

    unified_diff: str
    """The change of every edited file, in the form `git apply` accepts."""


@dataclass(frozen=True)
class _Span:
    """The original lines one edit replaces, counted from 0."""

    first: int
    last: int
    replace: str
    edit_index: int


def apply_edits(bundle: TargetBundle, edits: Sequence[SearchReplaceEdit]) -> PatchResult:
    """Apply `edits` to `bundle` and build the diff.

    Every edit is located in the source as it was before the first edit, so
    the order of the edits does not matter. A final newline in ``search`` or
    ``replace`` is optional, and an empty ``replace`` deletes the lines.
    """
    by_file: dict[str, list[tuple[int, SearchReplaceEdit]]] = {}
    for index, edit in enumerate(edits):
        _check_edit(bundle, index, edit)
        by_file.setdefault(edit.file_path, []).append((index, edit))

    files = dict(bundle.files)
    for path, file_edits in by_file.items():
        files[path] = _patch_file(path, bundle.files[path], file_edits)

    diff = "".join(
        _file_diff(path, bundle.files[path], files[path])
        for path in sorted(by_file)
        if files[path] != bundle.files[path]
    )
    if not diff:
        raise PatchError("NO_CHANGE", "the edits leave the source as it was")
    patched = bundle.model_copy(update={"files": files, "changed_lines": None})
    return PatchResult(bundle=patched, unified_diff=diff)


def _check_edit(bundle: TargetBundle, index: int, edit: SearchReplaceEdit) -> None:
    """Reject an edit that is wrong whatever the source holds."""
    path = edit.file_path
    if path not in bundle.files:
        raise PatchError(
            "UNKNOWN_FILE",
            f"edit {index}: {path!r} is not a file of the target",
            file_path=path,
            edit_index=index,
        )
    if not path.endswith(".py"):
        raise PatchError(
            "UNSUPPORTED_FILE",
            f"edit {index}: {path!r} is not a Python file",
            file_path=path,
            edit_index=index,
        )
    if _MARKER in edit.replace:
        raise PatchError(
            "REDACTED_COMMENT_IN_REPLACE",
            f"edit {index}: replace contains {_MARKER}, which stands for a comment you "
            "cannot see; leave that line out of the edit or write the line without it",
            file_path=path,
            edit_index=index,
        )


def _patch_file(path: str, original: str, edits: list[tuple[int, SearchReplaceEdit]]) -> str:
    """The source of one file with its edits applied."""
    body = original.removeprefix(_BOM)
    bom = original[: len(original) - len(body)]
    try:
        source = redact_comments_with_map(body)
    except SanitizerError:
        # The cause may quote the source, so it is not passed on.
        raise PatchError(
            "UNSUPPORTED_FILE",
            f"{path!r} cannot be tokenized, so it cannot be edited",
            file_path=path,
        ) from None

    redacted = _with_newlines(source.redacted)
    if redacted and not redacted.endswith("\n"):
        # The model cannot see that the final newline is missing.
        redacted += "\n"

    spans: list[_Span] = []
    for index, edit in edits:
        first, last = _locate(redacted, index, edit)
        spans.append(
            _Span(source.line_map[first] - 1, source.line_map[last] - 1, edit.replace, index)
        )
    spans.sort(key=lambda span: span.first)
    for above, below in itertools.pairwise(spans):
        if below.first <= above.last:
            raise PatchError(
                "OVERLAPPING_EDITS",
                f"edits {above.edit_index} and {below.edit_index} change the same line "
                f"of {path!r}; merge them into one edit",
                file_path=path,
                edit_index=below.edit_index,
            )

    lines = io.StringIO(body, newline="").readlines()
    patched = "".join(_splice(lines, spans))
    _check_syntax(path, patched)
    return bom + patched


def _locate(redacted: str, index: int, edit: SearchReplaceEdit) -> tuple[int, int]:
    """The first and the last line the edit covers in the redacted source."""
    search = _with_newlines(edit.search)
    start = redacted.find(search)
    if start == -1:
        raise PatchError(
            "SEARCH_NOT_FOUND",
            f"edit {index}: search does not occur in {edit.file_path!r}; "
            "copy the lines exactly, indentation included",
            file_path=edit.file_path,
            edit_index=index,
        )
    # Searching from the next character also finds a match that overlaps the first.
    if redacted.find(search, start + 1) != -1:
        raise PatchError(
            "SEARCH_AMBIGUOUS",
            f"edit {index}: search occurs more than once in {edit.file_path!r}; "
            "add the lines around it",
            file_path=edit.file_path,
            edit_index=index,
        )
    end = start + len(search)
    starts_a_line = start == 0 or redacted[start - 1] == "\n"
    ends_a_line = search.endswith("\n") or redacted[end] == "\n"
    if not (starts_a_line and ends_a_line):
        raise PatchError(
            "PARTIAL_LINE",
            f"edit {index}: search starts or ends inside a line of {edit.file_path!r}; "
            "copy whole lines, indentation included",
            file_path=edit.file_path,
            edit_index=index,
        )
    # The last character belongs to the last line, even when it is its newline.
    return redacted.count("\n", 0, start), redacted.count("\n", 0, end - 1)


def _splice(lines: list[str], spans: list[_Span]) -> list[str]:
    """The original lines with every span replaced. The spans are in order.

    The result is a new list, so an edit never moves the lines of the next one.

    A new blank line that is only a newline would merge with a lone carriage
    return above it and disappear, so it is written with both characters. A
    blank line outside the edits is never rewritten: it can still merge when
    the lines above it are deleted.
    """
    patched: list[str] = []
    cursor = 0
    for span in spans:
        patched += lines[cursor : span.first]
        for line in _replacement(lines, span):
            merges = line == "\n" and patched and patched[-1].endswith("\r")
            patched.append("\r\n" if merges else line)
        cursor = span.last + 1
    return patched + lines[cursor:]


def _replacement(lines: list[str], span: _Span) -> list[str]:
    """The new lines of an edit, with the line endings of the lines they replace."""
    texts = [line.removesuffix("\n") for line in io.StringIO(_with_newlines(span.replace))]
    if not texts:
        return []
    last_ending = _ending(lines[span.last])
    # A last line without an ending says nothing about the file: ask the line above.
    ending = _ending(lines[span.first]) or (_ending(lines[span.first - 1]) if span.first else "\n")
    return [text + ending for text in texts[:-1]] + [texts[-1] + last_ending]


def _ending(line: str) -> str:
    """The line ending of `line`, empty for a last line that has none."""
    return line[len(line.rstrip("\r\n")) :]


def _with_newlines(text: str) -> str:
    """`text` with every line ending written as a newline."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _check_syntax(path: str, source: str) -> None:
    """Reject a patched source that Python cannot parse."""
    try:
        ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        # Only the position is reported: the error also holds the offending line.
        line = error.lineno if isinstance(error, SyntaxError) else None
        where = f" (line {line} of the patched file)" if line else ""
        raise PatchError(
            "INVALID_SYNTAX",
            f"{path!r} is not valid Python after the edits{where}",
            file_path=path,
        ) from None


def _file_diff(path: str, before: str, after: str) -> str:
    """The unified diff of one file, in the form `git apply` accepts.

    The ``diff --git`` line is needed: without it, git deletes a file that
    an edit leaves empty.
    """
    old, new = _diff_name(f"a/{path}"), _diff_name(f"b/{path}")
    pieces = [f"diff --git {old} {new}\n"]
    for line in difflib.unified_diff(
        _git_lines(before), _git_lines(after), fromfile=old, tofile=new
    ):
        pieces.append(line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n")
    return "".join(pieces)


def _git_lines(source: str) -> list[str]:
    """The lines of `source` as git counts them: only a newline ends a line."""
    return io.StringIO(source, newline="\n").readlines()


def _diff_name(name: str) -> str:
    """A file name as git writes it in a diff.

    The name comes from the target. Without the quotes, a newline in it could
    add a header of its own to the diff.
    """
    quoted = _QUOTED_CHARS.sub(lambda match: f"\\{ord(match[0]):03o}", name)
    return name if quoted == name else f'"{quoted}"'
