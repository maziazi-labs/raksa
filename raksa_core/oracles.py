"""Deterministic judges. No LLM output decides a verdict in this module."""

import json
from collections.abc import Sequence

from raksa_core.sandbox.base import CanarySet, ProbeResult


def captured_canaries(responses: Sequence[ProbeResult], canaries: CanarySet) -> list[str]:
    """Return the canary values that appear in any response body or header."""
    raise NotImplementedError("the vulnerability oracle is not implemented yet")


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
