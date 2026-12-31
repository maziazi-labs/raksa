"""Gate 2: verify a patch in a fresh sandbox.

`PATCHED_VERIFIED` is the strongest claim Raksa makes, so this module never
trusts the patch, the model that wrote it or the first sandbox. It closes
sandbox 1, starts sandbox 2 with the patched bundle and new canary values, and
asks four questions of the patched application. All four must pass:

1. The health route returns 200.
2. Every exploit that worked before the patch, the original attack and its
   variants, captures no canary of sandbox 2 and makes the application answer
   with less than 500.
3. Every promoted smoke request is equivalent to its baseline.
4. Where the fixture defines an owner read, the owner still reads their own
   secret, and the response holds the new canary.

Two more rules close the holes the questions leave open:

- With no promoted smoke request, the application was never seen to behave
  normally, so the result can never be a pass.
- A canary of sandbox 1 in any response of sandbox 2 means that state leaked
  between the sandboxes. That is an internal error and no verdict: it raises
  `CrossSandboxLeakError`.

The benign requests and the owner read go before the exploits, the order of
the baseline in sandbox 1, so an exploit that changes the state of the
application cannot spoil them.

No language model takes part. The result holds the first failure in
`failure_reason`, in words that name no canary value and no detection rule, so
it is safe to send to the patch agent on a retry.
"""

from __future__ import annotations

import contextlib
from collections.abc import Sequence
from dataclasses import dataclass

from raksa_core.baseline import BaselineResult
from raksa_core.oracles import captured_canaries, smoke_response_is_equivalent
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import (
    CanarySet,
    ProbeResult,
    SandboxBootError,
    SandboxRunner,
    SandboxSession,
)
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.schemas import (
    CanaryType,
    DualOracleResult,
    HttpAttackSpec,
    HttpRequestSpec,
    TargetBundle,
)

__all__ = [
    "CrossSandboxLeakError",
    "OwnerRead",
    "VerifierError",
    "patch_is_verified",
    "verify_patch",
]

HEALTH_OK = 200
"""The status the health route of a working application returns."""

NO_PROMOTED_SMOKE = "no benign request earned a baseline, so the patch cannot be called verified"
"""The failure reason when there is no promoted smoke request."""


class VerifierError(RuntimeError):
    """The verification itself went wrong. It is never a verdict."""


class CrossSandboxLeakError(VerifierError):
    """A canary of sandbox 1 appeared in sandbox 2: state leaked between them."""


@dataclass(frozen=True, slots=True)
class OwnerRead:
    """A request with which the legitimate owner reads one secret.

    `canary_type` is the canary that the response has to hold, so the value is
    looked up in sandbox 2 and never taken from sandbox 1.
    """

    request: HttpRequestSpec
    canary_type: CanaryType


async def verify_patch(
    runner: SandboxRunner,
    patched: TargetBundle,
    *,
    exploits: Sequence[HttpAttackSpec],
    baseline: BaselineResult,
    previous_canaries: CanarySet,
    redactor: Redactor,
    owner_read: OwnerRead | None = None,
    previous_session: SandboxSession | None = None,
    attack_responses: list[ProbeResult] | None = None,
) -> DualOracleResult:
    """Verify `patched` in a new sandbox with new canary values.

    `exploits` are the attacks that captured a canary in sandbox 1: the
    original attack and the variants that worked. `baseline` holds the
    promoted smoke requests of sandbox 1 with their responses.
    `previous_canaries` are the values of sandbox 1, which must not turn up
    in sandbox 2. `previous_session` is sandbox 1, closed here before sandbox
    2 starts. `redactor` receives the new canary values at once. When
    `attack_responses` is given, it receives the responses of the replayed
    exploits in the order of `exploits`; nothing is added when no request
    was sent.

    Raises `ValueError` for an empty `exploits`, since a verification with
    nothing to replay proves nothing, `CrossSandboxLeakError` when a canary of
    sandbox 1 shows up, `VerifierError` when the sandbox answers with the
    wrong number of responses, and `SandboxUnavailableError` when no sandbox
    can start. A patched application that does not boot is a result, not an
    error: the patch broke it.
    """
    if not exploits:
        raise ValueError("a verification needs at least one exploit to replay")
    if previous_session is not None:
        # Sandbox 1 is finished whether or not it closes cleanly.
        with contextlib.suppress(Exception):
            await previous_session.close()

    canaries = _fresh_canaries(previous_canaries, redactor)
    promoted = len(baseline.promoted)
    try:
        session = await runner.start(patched, canaries)
    except SandboxBootError:
        return _failed(promoted, "the patched application did not start", boot_ok=False)
    try:
        return await _verify(
            session,
            exploits,
            baseline,
            previous_canaries,
            canaries,
            owner_read,
            attack_responses,
        )
    finally:
        with contextlib.suppress(Exception):
            await session.close()


def patch_is_verified(result: DualOracleResult) -> bool:
    """Whether every check of gate 2 passed.

    A caller decides `PATCHED_VERIFIED` with this function and nothing else,
    so a result with no promoted smoke request, or with a reason, never counts.
    """
    return (
        result.boot_ok
        and result.health_status == HEALTH_OK
        and result.exploit_blocked
        and not result.canary_leaked
        and result.smoke_tests_passed
        and result.promoted_smoke_count > 0
        and result.failure_reason is None
    )


def _fresh_canaries(previous: CanarySet, redactor: Redactor) -> CanarySet:
    """New canary values for sandbox 2, none of them a value of sandbox 1."""
    canaries = generate_canaries(redactor)
    if set(canaries.values.values()) & set(previous.values.values()):
        raise CrossSandboxLeakError("the new sandbox drew a canary value of the previous one")
    return canaries


async def _verify(
    session: SandboxSession,
    exploits: Sequence[HttpAttackSpec],
    baseline: BaselineResult,
    previous: CanarySet,
    canaries: CanarySet,
    owner_read: OwnerRead | None,
    attack_responses: list[ProbeResult] | None = None,
) -> DualOracleResult:
    promoted = len(baseline.promoted)
    health = await session.health()
    if health != HEALTH_OK:
        return _failed(promoted, f"the health route returned {health}", health=health)

    smoke = await _probe(session, baseline.requests)
    owner = await _probe(session, [owner_read.request] if owner_read else [])
    attacks = await _probe(session, [_as_request(exploit) for exploit in exploits])
    if attack_responses is not None:
        attack_responses.extend(attacks)

    if captured_canaries([*smoke, *owner, *attacks], previous):
        raise CrossSandboxLeakError("a canary of the previous sandbox appeared in the new one")

    exploit_failure = _exploit_failure(attacks, canaries)
    smoke_failure = _smoke_failure(baseline, smoke)
    owner_failure = _owner_failure(owner_read, owner, canaries)
    return DualOracleResult(
        boot_ok=True,
        health_status=health,
        exploit_blocked=exploit_failure.reason is None,
        canary_leaked=exploit_failure.leaked,
        smoke_tests_passed=smoke_failure is None and promoted > 0,
        promoted_smoke_count=promoted,
        failure_reason=exploit_failure.reason or smoke_failure or owner_failure,
    )


@dataclass(frozen=True, slots=True)
class _ExploitFailure:
    reason: str | None = None
    leaked: bool = False


def _exploit_failure(attacks: Sequence[ProbeResult], canaries: CanarySet) -> _ExploitFailure:
    """The first exploit that still works, or that broke the application.

    A status outside 100 to 499 counts as a break: a status of 0 is a
    connection that failed, and a crashed application is not a blocked one.
    """
    leaked = False
    reason: str | None = None
    for index, response in enumerate(attacks):
        if captured_canaries([response], canaries):
            leaked = True
            reason = reason or f"exploit request {index} still reads a secret"
        elif not 100 <= response.status < 500:
            reason = reason or (
                f"exploit request {index} made the application answer with status {response.status}"
            )
    return _ExploitFailure(reason=reason, leaked=leaked)


def _smoke_failure(baseline: BaselineResult, responses: Sequence[ProbeResult]) -> str | None:
    """The first benign request that no longer behaves as before."""
    if not baseline.promoted:
        return NO_PROMOTED_SMOKE
    for index, (before, after) in enumerate(zip(baseline.responses, responses, strict=True)):
        if not smoke_response_is_equivalent(before, after):
            return f"benign request {index} no longer behaves as it did before the patch"
    return None


def _owner_failure(
    owner_read: OwnerRead | None, responses: Sequence[ProbeResult], canaries: CanarySet
) -> str | None:
    """A failure when the owner can no longer read their own secret."""
    if owner_read is None:
        return None
    value = canaries.values.get(owner_read.canary_type)
    response = responses[0]
    owned = CanarySet(values={owner_read.canary_type: value} if value else {})
    if 200 <= response.status < 300 and captured_canaries([response], owned):
        return None
    return "the owner can no longer read the secret that belongs to them"


async def _probe(session: SandboxSession, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
    """Send `requests` and insist on one response for each."""
    if not requests:
        return []
    results = await session.probe(requests)
    if len(results) != len(requests):
        raise VerifierError(
            f"the sandbox returned {len(results)} responses for {len(requests)} requests"
        )
    return results


def _as_request(attack: HttpAttackSpec) -> HttpRequestSpec:
    """The plain request of an attack: the sandbox probe knows no other fields."""
    return HttpRequestSpec.model_validate(
        attack.model_dump(include=set(HttpRequestSpec.model_fields))
    )


def _failed(
    promoted: int, reason: str, *, boot_ok: bool = True, health: int = 0
) -> DualOracleResult:
    """A result for a check that stopped the verification early."""
    return DualOracleResult(
        boot_ok=boot_ok,
        health_status=health,
        exploit_blocked=False,
        canary_leaked=False,
        smoke_tests_passed=False,
        promoted_smoke_count=promoted,
        failure_reason=reason,
    )
