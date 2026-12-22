"""Deterministic judges. No LLM output decides a verdict in this module."""

from collections.abc import Sequence

from raksa_core.sandbox.base import CanarySet, ProbeResult


def captured_canaries(responses: Sequence[ProbeResult], canaries: CanarySet) -> list[str]:
    """Return the canary values that appear in any response body or header."""
    raise NotImplementedError("the vulnerability oracle is not implemented yet")


def smoke_response_is_equivalent(baseline: ProbeResult, patched: ProbeResult) -> bool:
    """Tell whether a benign request still behaves as it did before the patch."""
    raise NotImplementedError("the functionality oracle is not implemented yet")
