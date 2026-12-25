"""Deterministic judges. No LLM output decides a verdict in this module."""

import json
from collections.abc import Sequence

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
