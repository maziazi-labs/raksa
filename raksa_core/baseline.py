"""The benign baseline of sandbox 1, established before any attack runs.

An app that still answers after a patch proves nothing unless the same request
worked before it. This module probes candidate smoke requests in the unpatched
sandbox, keeps only the ones whose behaviour is reproducible, and hands their
responses to the later comparison.

The rules (from the issue):

* candidate requests from a fixture or ``raksa.yaml`` win over the ones the LLM
  wrote; LLM requests are used only when there is no curated list;
* only 2xx responses are promoted;
* every candidate runs twice and is dropped when its status or JSON shape
  changes between the two runs;
* the first response of each promoted request is kept as its baseline;
* with zero promoted requests, the final verdict is capped at
  ``NEEDS_HUMAN_REVIEW`` with ``NO_BASELINE_SMOKE_TESTS``.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from raksa_core.sandbox.base import ProbeResult, SandboxSession
from raksa_core.schemas import HttpRequestSpec, Verdict

NO_BASELINE_SMOKE_TESTS = "NO_BASELINE_SMOKE_TESTS"
"""The review reason when no smoke request earned a baseline."""

_Shape = tuple[object, ...]


@dataclass(frozen=True, slots=True)
class PromotedSmoke:
    """One smoke request with the stable response that becomes its baseline."""

    request: HttpRequestSpec
    response: ProbeResult


@dataclass(frozen=True, slots=True)
class BaselineResult:
    """The smoke requests whose responses can be compared after the patch."""

    promoted: tuple[PromotedSmoke, ...] = ()

    @property
    def requests(self) -> tuple[HttpRequestSpec, ...]:
        """The promoted request specs, in probe order."""
        return tuple(item.request for item in self.promoted)

    @property
    def responses(self) -> tuple[ProbeResult, ...]:
        """The corresponding baseline responses, in probe order."""
        return tuple(item.response for item in self.promoted)


async def promote_smoke_requests(
    session: SandboxSession,
    *,
    fixture_smoke_requests: Sequence[HttpRequestSpec] = (),
    config_smoke_requests: Sequence[HttpRequestSpec] = (),
    llm_smoke_requests: Sequence[HttpRequestSpec] = (),
) -> BaselineResult:
    """Probe smoke candidates twice in sandbox 1 and return the promoted ones.

    Call this before any attack runs on ``session``; the promoted responses are
    the reference for ``smoke_response_is_equivalent`` after the patch.
    """
    trusted = [*fixture_smoke_requests, *config_smoke_requests]
    candidates = trusted if trusted else list(llm_smoke_requests)
    if not candidates:
        return BaselineResult()

    probes = [spec for spec in candidates for _ in range(2)]
    results = await session.probe(probes)
    if len(results) != len(probes):
        raise RuntimeError(
            f"the baseline probe returned {len(results)} responses for {len(probes)} requests"
        )

    promoted: list[PromotedSmoke] = []
    for index, spec in enumerate(candidates):
        first, second = results[index * 2], results[index * 2 + 1]
        if not (200 <= first.status < 300):
            continue
        if first.status != second.status or response_shape(first.body) != response_shape(
            second.body
        ):
            continue
        promoted.append(PromotedSmoke(request=spec, response=first))
    return BaselineResult(promoted=tuple(promoted))


def cap_verdict(
    verdict: Verdict,
    baseline: BaselineResult,
    *,
    review_reason: str | None = None,
) -> tuple[Verdict, str | None]:
    """Return the verdict and review reason allowed by the baseline.

    A run with no promoted smoke request cannot claim that the app still works,
    so ``PATCHED_VERIFIED`` and ``PASS_NO_EXPLOIT_CONFIRMED`` are capped. A
    confirmed exploit is proved by a captured canary, not by the baseline, so
    ``BLOCKED_EXPLOIT_CONFIRMED`` survives. ``ERROR_DEGRADED`` stays degraded:
    a check that did not run is never promoted to a human review of behaviour.
    """
    if baseline.promoted or verdict not in ("PATCHED_VERIFIED", "PASS_NO_EXPLOIT_CONFIRMED"):
        return verdict, review_reason
    return "NEEDS_HUMAN_REVIEW", NO_BASELINE_SMOKE_TESTS


def response_shape(body: str) -> _Shape:
    """Describe the shape of a response body, ignoring scalar values.

    For JSON, the structure is recursive: keys, container types and element
    types matter, while ids, names and timestamps do not. A body that is not
    JSON has no shape other than its exact text, so a changing text response
    cannot pass as stable.
    """
    try:
        return _json_shape(json.loads(body))
    except (TypeError, ValueError, RecursionError):
        return ("text", body)


def _json_shape(value: Any) -> _Shape:
    if isinstance(value, dict):
        return ("dict", tuple(sorted((key, _json_shape(item)) for key, item in value.items())))
    if isinstance(value, list):
        return ("list", tuple(_json_shape(item) for item in value))
    if isinstance(value, bool):
        return ("bool",)
    if isinstance(value, int):
        return ("int",)
    if isinstance(value, float):
        return ("float",)
    if isinstance(value, str):
        return ("str",)
    if value is None:
        return ("null",)
    return ("other", type(value).__name__)
