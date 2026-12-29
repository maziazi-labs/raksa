"""The attack agent: turn recon output into concrete HTTP requests.

The model proposes an `AttackPlan`; deterministic code shapes it. The agent
gives the model the redacted and fenced source, the routes and sinks of recon,
tenant A's credentials, the resource ids tenant A knows and the path of the
canary file. It has no parameter for a canary value or for tenant B's
credentials, so neither can reach the prompt.

The model decides what a request looks like. Code decides which requests stay:

- A plan holds at most eight attacks and four smoke requests.
- Every flagged sink gets an attack while the limit allows. The sinks on
  changed lines come first, so a limit cuts the old code before the new code.
- A sink that no kept attack reaches is returned in `unresolved_sinks`, so a
  sink the plan does not test is never reported as clean.
- A second round names only the sinks that captured no canary, and carries the
  responses of round one inside the fence.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from raksa_core.agents.prompts import (
    MAX_ATTACKS,
    MAX_SMOKE_REQUESTS,
    build_attack_prompt,
    changed_first,
)
from raksa_core.attack_guard import DYNAMIC_ROUTE
from raksa_core.llm_client import LLMCompletion, StructuredLLM
from raksa_core.redaction import Redactor
from raksa_core.schemas import (
    AttackPlan,
    EndpointInfo,
    HttpAttackSpec,
    HttpTranscript,
    SinkInfo,
    StaticScanResult,
    TargetBundle,
)

__all__ = ["AttackerResult", "generate_attack_plan", "select_attacks", "uncovered_sinks"]


@dataclass(frozen=True, slots=True)
class AttackerResult:
    """The plan that may run, the sinks it does not test and the call that made it."""

    plan: AttackPlan
    unresolved_sinks: list[SinkInfo]
    completion: LLMCompletion[AttackPlan]


async def generate_attack_plan(
    llm: StructuredLLM,
    bundle: TargetBundle,
    recon: StaticScanResult,
    *,
    redactor: Redactor,
    credentials: Mapping[str, str] | None = None,
    resource_ids: Sequence[str] = (),
    canary_file_path: str | None = None,
    sinks: Sequence[SinkInfo] | None = None,
    transcripts: Sequence[HttpTranscript] = (),
) -> AttackerResult:
    """Ask the model for an attack plan, then cut it to the limits.

    `redactor` is required: it removes the secrets of the scan, such as the
    canary values and tenant B's credentials, from the prompt, whatever the
    source holds. A caller cannot forget it.

    A second round passes the `sinks` that round one left open and the
    `transcripts` of round one. Without them, the plan covers every flagged
    sink of recon.

    Raises `LLMProviderError` when the provider fails, and the error of the
    sanitizer when the source cannot be made safe to send.
    """
    prompt = build_attack_prompt(
        bundle,
        recon,
        credentials=credentials,
        resource_ids=resource_ids,
        canary_file_path=canary_file_path,
        redactor=redactor,
        sinks=sinks,
        transcripts=transcripts,
    )
    completion = await llm.complete(
        system=prompt.system, user=prompt.user, response_model=AttackPlan
    )
    targets = changed_first(recon.dangerous_sinks if sinks is None else sinks, bundle.changed_lines)
    attacks, unresolved = select_attacks(
        completion.output.attacks, targets, recon.endpoints, limit=MAX_ATTACKS
    )
    plan = AttackPlan(
        attacks=attacks,
        benign_smoke_requests=completion.output.benign_smoke_requests[:MAX_SMOKE_REQUESTS],
    )
    return AttackerResult(plan=plan, unresolved_sinks=unresolved, completion=completion)


def select_attacks(
    attacks: Sequence[HttpAttackSpec],
    sinks: Sequence[SinkInfo],
    endpoints: Sequence[EndpointInfo],
    *,
    limit: int = MAX_ATTACKS,
) -> tuple[list[HttpAttackSpec], list[SinkInfo]]:
    """Keep at most `limit` attacks, one per sink first, and list the sinks left bare.

    `sinks` is in priority order. An attack covers a sink when it has the class
    of the sink and reaches the route of the sink's handler. The first pass
    gives each sink one attack; the model's other attacks fill what is left.
    """
    chosen: list[int] = []
    for sink in sinks:
        if len(chosen) >= limit:
            break
        if any(_covers(attacks[index], sink, endpoints) for index in chosen):
            continue
        for index, attack in enumerate(attacks):
            if index not in chosen and _covers(attack, sink, endpoints):
                chosen.append(index)
                break
    for index in range(len(attacks)):
        if len(chosen) >= limit:
            break
        if index not in chosen:
            chosen.append(index)
    kept = [attacks[index] for index in sorted(chosen)]
    return kept, uncovered_sinks(sinks, kept, endpoints)


def uncovered_sinks(
    sinks: Sequence[SinkInfo],
    attacks: Sequence[HttpAttackSpec],
    endpoints: Sequence[EndpointInfo],
) -> list[SinkInfo]:
    """The sinks that no attack in `attacks` reaches, in the order they are given."""
    return [
        sink for sink in sinks if not any(_covers(attack, sink, endpoints) for attack in attacks)
    ]


def _covers(attack: HttpAttackSpec, sink: SinkInfo, endpoints: Sequence[EndpointInfo]) -> bool:
    """Whether the attack is of the sink's class and reaches the sink's handler."""
    if attack.vuln_class != sink.vuln_class:
        return False
    routes = [endpoint for endpoint in endpoints if endpoint.handler == sink.handler]
    if sink.handler is None or not routes:
        # Without a known route for the handler, the class is all there is to match.
        return True
    return any(_reaches(attack, route) for route in routes)


def _reaches(attack: HttpAttackSpec, route: EndpointInfo) -> bool:
    """Whether the method and the path of the attack match the route.

    A route that recon could not resolve matches anything. The guard has the
    same rule, but it logs every request it drops, and a probe here is not a
    drop, so the agent does its own comparison.
    """
    if route.path == DYNAMIC_ROUTE or route.method.upper() == DYNAMIC_ROUTE.upper():
        return True
    if route.method.upper() != attack.method.upper():
        return False
    wanted = attack.path.split("?", 1)[0].strip("/").split("/")
    actual = route.path.strip("/").split("/")
    if actual[-1].startswith("{") and actual[-1].endswith(":path}"):
        # A greedy parameter swallows every segment that is left.
        return len(wanted) >= len(actual) and _segments_match(
            wanted[: len(actual) - 1], actual[:-1]
        )
    return _segments_match(wanted, actual)


def _segments_match(wanted: Sequence[str], actual: Sequence[str]) -> bool:
    """Whether every segment is equal, or the route segment is a path parameter."""
    return len(wanted) == len(actual) and all(
        (route.startswith("{") and route.endswith("}")) or request == route
        for request, route in zip(wanted, actual, strict=True)
    )
