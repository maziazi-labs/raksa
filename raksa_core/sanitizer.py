"""Prompt-injection defense for source code that is sent to an LLM.

The source of a target is hostile input. A comment can carry an instruction
that the model follows instead of the task it was given, so every comment is
replaced before the source reaches a model.

The redaction keeps the shape of the source: the number of lines, the
columns of the code and the tree of the syntax are the same before and
after. A patch step can therefore apply an edit that was proposed against
the redacted source to the original source, with the line-by-line map that
:func:`redact_comments_with_map` keeps.

A source that cannot be tokenized is refused: its comments cannot be found,
so it cannot be made safe, and it is never sent as it is.
"""

from __future__ import annotations

import io
import tokenize
from dataclasses import dataclass

COMMENT_MARKER = "# [REDACTED_COMMENT]"
"""What every comment is replaced with."""


class SanitizerError(Exception):
    """The source could not be made safe to send to a model."""


class UntokenizableSourceError(SanitizerError):
    """The source could not be tokenized, so its comments cannot be found."""


@dataclass(frozen=True)
class RedactedSource:
    """A redacted source and the map back to the original, line by line.

    The redacted source has as many lines as the original, and every
    redacted line points at the original line it came from. The patch step
    needs that map: the model proposes an edit against the redacted source,
    where a comment holds the marker, while the edit has to be applied to
    the original source, where the comment still holds its own text.
    """

    redacted: str
    """The source without comments, safe to send to a model."""

    original: str
    """The source the redaction was made from."""

    original_lines: tuple[str, ...]
    """The lines of the original source, without their line ending."""

    line_map: tuple[int, ...]
    """For every redacted line, the number of the original line it came from."""

    def original_line(self, number: int) -> str:
        """The text of an original line, by its number in the redacted source."""
        return self.original_lines[self.line_map[number - 1] - 1]


def redact_comments(source: str) -> str:
    """Replace every comment token, keeping code, strings and line numbers unchanged."""
    return redact_comments_with_map(source).redacted


def redact_comments_with_map(source: str) -> RedactedSource:
    """Redact the comments of `source` and keep the map back to the original.

    The source is refused when it cannot be tokenized: the comments of such a
    source cannot be found, so they cannot be replaced.
    """
    spans = _comment_spans(source)
    redacted = _replace(source, spans)
    original_lines = _split_lines(source)
    redacted_lines = _split_lines(redacted)
    if len(redacted_lines) != len(original_lines):
        raise SanitizerError(
            "the redaction changed the number of lines of the source: "
            f"{len(original_lines)} became {len(redacted_lines)}"
        )
    return RedactedSource(
        redacted=redacted,
        original=source,
        original_lines=tuple(original_lines),
        line_map=tuple(range(1, len(original_lines) + 1)),
    )


def fence_untrusted(source: str) -> str:
    """Wrap source in a tag whose name the source cannot predict."""
    raise NotImplementedError("untrusted-code fencing is not implemented yet")


def _comment_spans(source: str) -> list[tuple[int, int]]:
    """The offsets of every comment of `source`, in the order they appear.

    A comment is a single token of the tokenizer, so the text of a string,
    of an f-string or of a multi-line string is never part of a span.

    Every failure of the tokenizer is a refusal: the source of a target is
    hostile input, and a tokenizer that raises something else would take the
    whole scan down instead of one file.
    """
    starts = _line_starts(source)
    spans: list[tuple[int, int]] = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(source, newline="").readline):
            if token.type != tokenize.COMMENT:
                continue
            spans.append((_offset(starts, token.start), _offset(starts, token.end)))
    except SanitizerError:
        raise
    except Exception as error:
        raise UntokenizableSourceError(
            f"the source could not be tokenized, so its comments cannot be redacted: {error!r}"
        ) from error
    return spans


def _offset(starts: list[int], position: tuple[int, int]) -> int:
    """The offset of a token position in the source."""
    line, column = position
    if not 1 <= line <= len(starts):
        raise UntokenizableSourceError(
            f"the source could not be tokenized: line {line} is outside the source"
        )
    return starts[line - 1] + column


def _replace(source: str, spans: list[tuple[int, int]]) -> str:
    """Replace every span of `source` with the comment marker."""
    pieces: list[str] = []
    cursor = 0
    for start, end in spans:
        pieces.append(source[cursor:start])
        pieces.append(COMMENT_MARKER)
        cursor = end
    pieces.append(source[cursor:])
    return "".join(pieces)


def _line_starts(source: str) -> list[int]:
    """The offset every line of `source` starts at.

    A line ends at a newline, at a carriage return or at a carriage return
    followed by a newline, the way the tokenizer counts them.
    """
    starts = [0]
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char == "\r":
            index += 2 if source[index + 1 : index + 2] == "\n" else 1
            starts.append(index)
        elif char == "\n":
            index += 1
            starts.append(index)
        else:
            index += 1
    return starts


def _split_lines(source: str) -> list[str]:
    """The lines of `source`, without their line ending."""
    lines: list[str] = []
    start = 0
    for index, char in enumerate(source):
        if char == "\n":
            lines.append(source[start:index])
            start = index + 1
        elif char == "\r":
            lines.append(source[start:index])
            start = index + 2 if source[index + 1 : index + 2] == "\n" else index + 1
    if start < len(source):
        lines.append(source[start:])
    return lines
