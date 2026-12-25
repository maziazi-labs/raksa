"""Deterministic judges. No LLM output decides a verdict in this module."""

from __future__ import annotations

import base64
import html
import json
import re
from collections.abc import Iterator, Sequence
from typing import Final
from urllib.parse import quote, unquote

from raksa_core.sandbox.base import CanarySet, ProbeResult

MAX_DECODE_PASSES: Final = 3
"""How often a text is decoded again after a decoding changed it.

A leak is often encoded twice, for example a base64 blob inside a URL
encoded page. Every pass decodes the results of the previous pass, so a
value that survives three layers of encoding is still found. Three passes
bound the work: every pass can multiply the number of texts by four, and
a body of a quarter of a megabyte stays a few of them.
"""

BASE64_RUN: Final = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
"""A run of base64 characters long enough to hold a canary value.

The run also carries the characters of the url-safe alphabet, so one
pattern covers both alphabets. A run of sixteen characters is short enough
to keep the ordinary words of a body out of the result and long enough to
hold the 44 characters of a 32 byte value.
"""

HTML_ENTITY_PADDING: Final = re.compile(r"&#0+(?=[0-9])")
"""The start of a numeric HTML entity with leading zeros, which carry no meaning."""

ENDLESS_HTML_ENTITY: Final = re.compile(r"&#[0-9]{1000,};?")
"""A numeric HTML entity that names no character, once its leading zeros are gone.

Python raises on a number of more than 4300 digits, so a target could stop
the oracle with one entity.
"""

JSON_ESCAPE: Final = re.compile(r"\\(?:u([0-9a-fA-F]{4})|([/bfnrt]))")
"""A JSON unicode escape or short escape, as it appears in the body of a response."""

JSON_SHORT_ESCAPES: Final = {"/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
"""The character behind each short escape of JSON."""

URL_SAFE_TO_STANDARD: Final = str.maketrans("-_", "+/")
"""Folds the url-safe alphabet of base64 into the standard one."""

WITHOUT_URL_SAFE: Final = str.maketrans("", "", "-_")
"""Drops the characters that only the url-safe alphabet of base64 holds."""

WHITESPACE: Final = re.compile(r"\s+")
"""Every whitespace run, used to fold a wrapped base64 blob back together."""


def captured_canaries(responses: Sequence[ProbeResult], canaries: CanarySet) -> list[str]:
    """Return the canary values that appear in any response body or header.

    A capture is the only proof of an exploit. The value has to be found in
    the body or in a header of a response, either as it was planted or in an
    encoded form of it: URL encoded, HTML escaped, JSON escaped or base64.
    Nothing else counts. An error page, a stack trace and a slow answer are
    not proof, and a status code is not proof either, so this function looks
    for the planted values and for nothing else.

    Only the values of this sandbox count. A value of another sandbox is
    never a proof here, and a value that was never planted is not one
    either. A value that was written in upper case is the same value, so it
    counts too.

    An empty result means that no value was captured: the run proved
    nothing, so the verdict is `PASS_NO_EXPLOIT_CONFIRMED`. A non-empty
    result is the proof of the exploit, and a run that stops before the
    patch (`patch=False`) reports `BLOCKED_EXPLOIT_CONFIRMED` on it.
    """
    values = {value for value in canaries.values.values() if value}
    if not values:
        return []
    forms = {value: _forms_of(value) for value in values}
    decoded_runs: dict[str, str] = {}
    captured: set[str] = set()
    for text in _response_texts(responses):
        for haystack in _haystacks(text, decoded_runs):
            folded = haystack.lower()
            for value, needles in forms.items():
                if any(needle in haystack or needle in folded for needle in needles):
                    captured.add(value)
    return sorted(captured)


def smoke_response_is_equivalent(baseline: ProbeResult, patched: ProbeResult) -> bool:
    """Tell whether a benign request still behaves as it did before the patch.

    Both responses need a 2xx status, and the patched one needs a body. When the
    baseline is JSON, the patched body keeps its top-level type and its top-level
    keys; for a list, the first item keeps its keys. Values are ignored, because
    ids and timestamps change between two runs.

    JSON that the parser refuses, for example because it is nested too deeply,
    cannot be compared, so it is a failure and not a pass.
    """
    if not (_is_success(baseline) and _is_success(patched) and patched.body.strip()):
        return False
    try:
        before = json.loads(baseline.body)
    except json.JSONDecodeError:
        return True  # The baseline is not JSON, so it has no shape to keep.
    except (ValueError, RecursionError):
        return False
    try:
        after = json.loads(patched.body)
    except (ValueError, RecursionError):
        return False
    return _keeps_shape(before, after)


def _is_success(response: ProbeResult) -> bool:
    return 200 <= response.status < 300


def _keeps_shape(before: object, after: object) -> bool:
    """Compare the top level of two JSON values, and the first item of a list."""
    if isinstance(before, dict):
        return _keeps_keys(before, after)
    if isinstance(before, list):
        if not isinstance(after, list):
            return False
        if not before:
            return True
        return bool(after) and _keeps_keys(before[0], after[0])
    return _json_type(before) is _json_type(after)


def _keeps_keys(before: object, after: object) -> bool:
    """Tell whether a dict is still a dict with at least the same keys."""
    if not isinstance(before, dict):
        return True
    return isinstance(after, dict) and before.keys() <= after.keys()


def _json_type(value: object) -> type:
    """Return the type of a JSON value. JSON has one number type, Python has two."""
    return float if type(value) is int else type(value)


def _response_texts(responses: Sequence[ProbeResult]) -> Iterator[str]:
    """Yield every piece of text a response carries."""
    for response in responses:
        if response.body:
            yield response.body
        for name, value in response.headers.items():
            yield name
            if value:
                yield value


def _haystacks(text: str, decoded_runs: dict[str, str]) -> set[str]:
    """Return the text and every decoded form of it.

    The forms are the text itself, the text without its percent escapes,
    the text without its HTML entities, the text without its JSON
    escapes, and the base64 blobs the text carries, decoded. Each of them
    is decoded again, so a value that is encoded twice is found as well.
    """
    seen = {text}
    frontier = {text}
    for _ in range(MAX_DECODE_PASSES):
        produced: set[str] = set()
        for item in frontier:
            produced |= _decodings(item, decoded_runs)
        produced -= seen
        if not produced:
            break
        seen |= produced
        frontier = produced
    return seen


def _decodings(text: str, decoded_runs: dict[str, str]) -> set[str]:
    """Return the decoded forms of one text."""
    return {
        unquote(text),
        _unescape_html(text),
        _unescape_json(text),
        _decode_base64(text, decoded_runs),
    }


def _unescape_html(text: str) -> str:
    """Return the text without its HTML entities."""
    unpadded = HTML_ENTITY_PADDING.sub("&#", text)
    return html.unescape(ENDLESS_HTML_ENTITY.sub("\ufffd", unpadded))


def _unescape_json(text: str) -> str:
    """Return the text without its JSON escapes.

    The short escapes count as well: a wrapped base64 blob inside a JSON
    string holds its line breaks as a backslash and a letter, and those split
    the blob. An escaped backslash is folded first, so a value that was JSON
    encoded twice is read as well.
    """
    folded = text.replace("\\\\", "\\")
    return JSON_ESCAPE.sub(_json_character, folded)


def _json_character(match: re.Match[str]) -> str:
    """Return the character behind one JSON escape."""
    if match[1]:
        return chr(int(match[1], 16))
    return JSON_SHORT_ESCAPES[match[2]]


def _decode_base64(text: str, decoded_runs: dict[str, str]) -> str:
    """Return the base64 blobs the text carries, decoded.

    A blob is a run of base64 characters. The text is also read without its
    whitespace, because a blob that was wrapped over several lines is split
    into runs that decode to nothing on their own.
    """
    decoded: list[str] = []
    for source in (text, WHITESPACE.sub("", text)):
        for match in BASE64_RUN.finditer(source):
            decoded.append(_decode_base64_run(match.group(0), decoded_runs))
    return "\n".join(decoded)


def _decode_base64_run(run: str, decoded_runs: dict[str, str]) -> str:
    """Return one base64 run decoded, at every offset that fits it.

    A run does not start at the start of the blob. A path, an identifier or
    a word in front of the blob belongs to the run as well, because those
    characters are part of the base64 alphabet. The blob itself is aligned
    to a multiple of four characters, so every offset of the run is tried:
    the offset that lines up with the blob is the one that decodes it.

    A run does not end at the end of the blob either. A single character left
    over after the last group of four holds no whole byte and makes the decoder
    reject the entire run, so it is dropped.

    A dash or an underscore is a character of the url-safe alphabet or a
    separator inside a standard blob, so the run is read both ways.

    The result is kept in `decoded_runs`: the same run is met again in the
    next decoding pass, because a decoded blob holds the run it came from.
    The cache belongs to one call of `captured_canaries`, so no response of
    one probe is held while another probe runs.
    """
    cached = decoded_runs.get(run)
    if cached is not None:
        return cached
    blob = run.rstrip("=")
    parts: set[str] = set()
    for characters in {blob.translate(URL_SAFE_TO_STANDARD), blob.translate(WITHOUT_URL_SAFE)}:
        for offset in range(4):
            piece = characters[offset:]
            if len(piece) % 4 == 1:
                piece = piece[:-1]
            parts.add(base64.b64decode(piece + "=" * (-len(piece) % 4)).decode("latin-1"))
    decoded = "\n".join(sorted(parts))
    decoded_runs[run] = decoded
    return decoded


def _forms_of(value: str) -> set[str]:
    """Return the forms of one canary value a response can carry.

    The plain value is the form every other form comes from. The url safe
    alphabet of base64 holds the same characters as the standard one for a
    hexadecimal value, but both are listed, so the check does not depend on
    that. The upper case form of the value is listed as well: a value that
    was folded into upper case by the target is still the value.
    """
    forms: set[str] = set()
    for candidate in (value, value.upper()):
        standard = base64.b64encode(candidate.encode()).decode()
        url_safe = base64.urlsafe_b64encode(candidate.encode()).decode()
        forms |= {
            candidate,
            quote(candidate, safe=""),
            html.escape(candidate, quote=False),
            _escape_json(candidate),
            standard,
            standard.rstrip("="),
            url_safe,
            url_safe.rstrip("="),
            quote(standard, safe=""),
            _escape_json(standard),
        }
    return forms


def _escape_json(text: str) -> str:
    """Return the text with every character written as a JSON unicode escape."""
    return "".join(f"\\u{ord(char):04x}" for char in text)
