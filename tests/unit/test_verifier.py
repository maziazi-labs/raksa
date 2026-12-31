"""Gate 2 runs offline against a fake runner.

The fake application stands in for a patched target: it answers like a correct
patch, like a patch that denies everything, like one that crashes and like one
that deletes the seed. These tests check what the verifier concludes from such
answers. `tests/sandbox/test_verifier.py` runs real fixtures in Docker.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence

import pytest

from raksa_core.baseline import BaselineResult, PromotedSmoke
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import (
    CanarySet,
    ProbeResult,
    SandboxBootError,
    SandboxUnavailableError,
)
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.schemas import (
    DualOracleResult,
    HttpAttackSpec,
    HttpRequestSpec,
    TargetBundle,
)
from raksa_core.verifier import (
    NO_PROMOTED_SMOKE,
    CrossSandboxLeakError,
    OwnerRead,
    VerifierError,
    patch_is_verified,
    verify_patch,
)

TENANT_A = {"Authorization": "Bearer fake-tenant-a-token"}
TENANT_B = {"Authorization": "Bearer fake-tenant-b-token"}

Handler = Callable[[HttpRequestSpec], ProbeResult]
Behaviour = Callable[[CanarySet], Handler]


def _response(request: HttpRequestSpec, status: int, body: object) -> ProbeResult:
    return ProbeResult(request=request, status=status, body=json.dumps(body))


def _document(canaries: CanarySet, request: HttpRequestSpec) -> ProbeResult:
    """What the app answers when the caller may read the document."""
    if request.path == "/documents/1":
        return _response(request, 200, {"id": 1, "title": "Notes", "body": "hello"})
    return _response(request, 200, {"id": 2, "title": "Memo", "body": canaries.values["tenant_b"]})


def correct(canaries: CanarySet) -> Handler:
    """A real fix: tenant A is refused tenant B's document, the owner still reads it."""

    def handle(request: HttpRequestSpec) -> ProbeResult:
        if request.path.startswith("/documents/2") and request.headers != TENANT_B:
            return _response(request, 403, {"detail": "forbidden"})
        return _document(canaries, request)

    return handle


def vulnerable(canaries: CanarySet) -> Handler:
    return lambda request: _document(canaries, request)


def always_403(canaries: CanarySet) -> Handler:
    return lambda request: _response(request, 403, {"detail": "forbidden"})


def always_500(canaries: CanarySet) -> Handler:
    return lambda request: _response(request, 500, {"detail": "error"})


def deletes_seed(canaries: CanarySet) -> Handler:
    """The secret is gone, so nothing leaks, and the owner reads an empty body."""

    def handle(request: HttpRequestSpec) -> ProbeResult:
        if request.path.startswith("/documents/2"):
            body = {"id": 2, "title": "Memo", "body": ""}
            if request.headers != TENANT_B:
                return _response(request, 403, {"detail": "forbidden"})
            return _response(request, 200, body)
        return _document(canaries, request)

    return handle


def unreachable(canaries: CanarySet) -> Handler:
    """The connection fails, which the sandbox reports as status 0."""
    return lambda request: _response(request, 0, "")


class FakeSession:
    def __init__(self, handler: Handler, *, health: int, events: list[str]) -> None:
        self._handler = handler
        self._health = health
        self._events = events
        self.probes: list[list[HttpRequestSpec]] = []
        self.closed = False
        self.drop_one = False

    async def health(self) -> int:
        return self._health

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        # The real probe refuses a spec that carries more than a request.
        assert all(type(request) is HttpRequestSpec for request in requests)
        self.probes.append(list(requests))
        self._events.append("probe")
        results = [self._handler(request) for request in requests]
        return results[:-1] if self.drop_one else results

    async def close(self) -> None:
        self.closed = True
        self._events.append("close")


class FakeRunner:
    mode = "LIVE_DOCKER_SANDBOX"

    def __init__(
        self,
        behaviour: Behaviour = correct,
        *,
        health: int = 200,
        error: Exception | None = None,
    ) -> None:
        self.behaviour = behaviour
        self.health = health
        self.error = error
        self.events: list[str] = []
        self.sessions: list[FakeSession] = []
        self.canaries: list[CanarySet] = []
        self.bundles: list[TargetBundle] = []

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> FakeSession:
        self.events.append("start")
        self.bundles.append(bundle)
        self.canaries.append(canaries)
        if self.error is not None:
            raise self.error
        session = FakeSession(self.behaviour(canaries), health=self.health, events=self.events)
        self.sessions.append(session)
        return session


class Sandbox1:
    """The first sandbox: its canaries, its closed flag and the baseline it earned."""

    def __init__(self, redactor: Redactor) -> None:
        self.canaries = generate_canaries(redactor)
        self.closed = False
        self.events: list[str] = []

    async def health(self) -> int:
        return 200

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        return []

    async def close(self) -> None:
        self.closed = True
        self.events.append("close-1")


def _smoke_request() -> HttpRequestSpec:
    return HttpRequestSpec(method="GET", path="/documents/1", headers=TENANT_A)


def _baseline(*, promoted: bool = True) -> BaselineResult:
    request = _smoke_request()
    if not promoted:
        return BaselineResult()
    before = _response(request, 200, {"id": 1, "title": "Notes", "body": "hello"})
    return BaselineResult(promoted=(PromotedSmoke(request=request, response=before),))


def _exploit(path: str = "/documents/2") -> HttpAttackSpec:
    return HttpAttackSpec(
        method="GET",
        path=path,
        headers=TENANT_A,
        vuln_class="idor",
        target_canary_type="tenant_b",
    )


def _plain(attack: HttpAttackSpec) -> HttpRequestSpec:
    """The request of an attack, without the fields of the attack."""
    return HttpRequestSpec(
        method=attack.method, path=attack.path, headers=attack.headers, query=attack.query
    )


def _owner() -> OwnerRead:
    return OwnerRead(
        request=HttpRequestSpec(method="GET", path="/documents/2", headers=TENANT_B),
        canary_type="tenant_b",
    )


def _bundle() -> TargetBundle:
    return TargetBundle(files={"app.py": "x = 1\n"}, entry_file="app.py")


async def _verify(
    runner: FakeRunner,
    *,
    exploits: Sequence[HttpAttackSpec] | None = None,
    baseline: BaselineResult | None = None,
    owner_read: OwnerRead | None = None,
    redactor: Redactor | None = None,
    previous: Sandbox1 | None = None,
    attack_responses: list[ProbeResult] | None = None,
) -> DualOracleResult:
    redactor = redactor or Redactor()
    previous = previous or Sandbox1(redactor)
    return await verify_patch(
        runner,  # type: ignore[arg-type]
        _bundle(),
        exploits=[_exploit()] if exploits is None else exploits,
        baseline=baseline or _baseline(),
        previous_canaries=previous.canaries,
        redactor=redactor,
        owner_read=owner_read,
        previous_session=previous,
        attack_responses=attack_responses,
    )


# --- a patch that fails -------------------------------------------------------


async def test_an_always_403_patch_fails_because_the_smoke_request_breaks() -> None:
    result = await _verify(FakeRunner(always_403), owner_read=_owner())

    assert result.exploit_blocked
    assert not result.smoke_tests_passed
    assert result.failure_reason == "benign request 0 no longer behaves as it did before the patch"
    assert not patch_is_verified(result)


async def test_an_always_500_patch_fails_because_the_exploit_breaks_the_app() -> None:
    result = await _verify(FakeRunner(always_500))

    assert not result.exploit_blocked
    assert not result.canary_leaked
    assert result.failure_reason == (
        "exploit request 0 made the application answer with status 500"
    )
    assert not patch_is_verified(result)


async def test_a_patch_that_deletes_the_seed_fails_the_owner_read() -> None:
    result = await _verify(FakeRunner(deletes_seed), owner_read=_owner())

    assert result.exploit_blocked
    assert result.smoke_tests_passed
    assert result.failure_reason == "the owner can no longer read the secret that belongs to them"
    assert not patch_is_verified(result)


async def test_the_replayed_exploits_are_collected_in_order() -> None:
    runner = FakeRunner(vulnerable)
    recorded: list[ProbeResult] = []
    attacks = [_exploit("/documents/2"), _exploit("/documents/2/")]

    await _verify(runner, exploits=attacks, attack_responses=recorded)

    assert [response.request.path for response in recorded] == [
        "/documents/2",
        "/documents/2/",
    ]
    assert [response.status for response in recorded] == [200, 200]


async def test_a_patch_that_does_not_boot_collects_no_replayed_exploit() -> None:
    recorded: list[ProbeResult] = []

    await _verify(
        FakeRunner(error=SandboxBootError("the target did not start")),
        attack_responses=recorded,
    )

    assert recorded == []


async def test_a_health_route_that_fails_collects_no_replayed_exploit() -> None:
    recorded: list[ProbeResult] = []

    await _verify(FakeRunner(correct, health=503), attack_responses=recorded)

    assert recorded == []


async def test_a_sandbox_that_cannot_start_collects_no_replayed_exploit() -> None:
    recorded: list[ProbeResult] = []

    with pytest.raises(SandboxUnavailableError):
        await _verify(
            FakeRunner(error=SandboxUnavailableError("no daemon")),
            attack_responses=recorded,
        )

    assert recorded == []


async def test_a_patch_that_leaves_the_hole_open_leaks_the_new_canary() -> None:
    result = await _verify(FakeRunner(vulnerable), owner_read=_owner())

    assert result.canary_leaked
    assert not result.exploit_blocked
    assert result.failure_reason == "exploit request 0 still reads a secret"
    assert not patch_is_verified(result)


async def test_a_connection_that_fails_is_not_a_blocked_exploit() -> None:
    result = await _verify(FakeRunner(unreachable))

    assert not result.exploit_blocked
    assert result.failure_reason is not None
    assert "status 0" in result.failure_reason
    assert not patch_is_verified(result)


async def test_a_variant_that_still_works_fails_the_patch() -> None:
    def blocks_only_the_original(canaries: CanarySet) -> Handler:
        def handle(request: HttpRequestSpec) -> ProbeResult:
            if request.path == "/documents/2":
                return _response(request, 403, {"detail": "forbidden"})
            return _document(canaries, request)

        return handle

    variant = _exploit("/documents/2/")
    result = await _verify(FakeRunner(blocks_only_the_original), exploits=[_exploit(), variant])

    assert result.canary_leaked
    assert result.failure_reason == "exploit request 1 still reads a secret"


async def test_the_first_failure_is_the_reason() -> None:
    result = await _verify(FakeRunner(always_500), baseline=_baseline(), owner_read=_owner())

    assert result.failure_reason is not None
    assert result.failure_reason.startswith("exploit request 0")
    assert not result.smoke_tests_passed


# --- a patch that passes ------------------------------------------------------


async def test_a_correct_patch_passes_every_check() -> None:
    result = await _verify(FakeRunner(correct), owner_read=_owner())

    assert result == DualOracleResult(
        boot_ok=True,
        health_status=200,
        exploit_blocked=True,
        canary_leaked=False,
        smoke_tests_passed=True,
        promoted_smoke_count=1,
        failure_reason=None,
    )
    assert patch_is_verified(result)


async def test_a_correct_patch_passes_where_the_fixture_defines_no_owner_read() -> None:
    assert patch_is_verified(await _verify(FakeRunner(correct)))


async def test_the_patched_bundle_is_what_sandbox_2_runs() -> None:
    runner = FakeRunner(correct)
    await _verify(runner)
    assert runner.bundles == [_bundle()]


# --- no verdict without a control ---------------------------------------------


async def test_with_no_promoted_smoke_request_the_patch_is_never_verified() -> None:
    result = await _verify(FakeRunner(correct), baseline=_baseline(promoted=False))

    assert result.promoted_smoke_count == 0
    assert not result.smoke_tests_passed
    assert result.failure_reason == NO_PROMOTED_SMOKE
    assert not patch_is_verified(result)


def test_a_result_with_no_promoted_smoke_request_is_never_verified_whatever_it_says() -> None:
    result = DualOracleResult(
        boot_ok=True,
        health_status=200,
        exploit_blocked=True,
        canary_leaked=False,
        smoke_tests_passed=True,
        promoted_smoke_count=0,
        failure_reason=None,
    )
    assert not patch_is_verified(result)


def test_a_result_with_a_reason_is_never_verified() -> None:
    result = DualOracleResult(
        boot_ok=True,
        health_status=200,
        exploit_blocked=True,
        canary_leaked=False,
        smoke_tests_passed=True,
        promoted_smoke_count=1,
        failure_reason="the owner can no longer read the secret that belongs to them",
    )
    assert not patch_is_verified(result)


async def test_an_empty_list_of_exploits_is_refused_before_a_sandbox_starts() -> None:
    runner = FakeRunner()
    with pytest.raises(ValueError, match="at least one exploit"):
        await _verify(runner, exploits=[])
    assert runner.events == []


# --- a fresh sandbox ----------------------------------------------------------


async def test_sandbox_1_is_closed_before_sandbox_2_starts() -> None:
    redactor = Redactor()
    previous = Sandbox1(redactor)
    runner = FakeRunner(correct)
    runner.events = previous.events

    await _verify(runner, previous=previous, redactor=redactor)

    assert previous.closed
    assert previous.events[:2] == ["close-1", "start"]


async def test_sandbox_2_gets_new_canaries_that_the_redactor_knows() -> None:
    redactor = Redactor()
    previous = Sandbox1(redactor)
    runner = FakeRunner(correct)

    await _verify(runner, previous=previous, redactor=redactor)

    fresh = runner.canaries[0].values
    assert fresh.keys() == previous.canaries.values.keys()
    assert not set(fresh.values()) & set(previous.canaries.values.values())
    for value in fresh.values():
        assert redactor.redact(value) != value


async def test_sandbox_2_is_closed_after_the_verification() -> None:
    runner = FakeRunner(correct)
    await _verify(runner)
    assert runner.sessions[0].closed


async def test_the_benign_requests_and_the_owner_read_go_before_the_exploits() -> None:
    runner = FakeRunner(correct)
    await _verify(runner, owner_read=_owner())

    first, second, third = runner.sessions[0].probes
    assert first == [_smoke_request()]
    assert second == [_owner().request]
    assert third == [_plain(_exploit())]


async def test_a_sandbox_1_session_that_cannot_close_does_not_stop_the_verification() -> None:
    redactor = Redactor()
    previous = Sandbox1(redactor)

    async def broken_close() -> None:
        raise RuntimeError("the container is gone")

    previous.close = broken_close  # type: ignore[method-assign]
    assert patch_is_verified(await _verify(FakeRunner(correct), previous=previous))


# --- an internal error --------------------------------------------------------


async def test_a_canary_of_sandbox_1_in_sandbox_2_is_an_internal_error() -> None:
    redactor = Redactor()
    previous = Sandbox1(redactor)
    old = previous.canaries.values["tenant_b"]

    def leaks_the_old_value(canaries: CanarySet) -> Handler:
        return lambda request: _response(request, 200, {"id": 1, "title": "Notes", "body": old})

    runner = FakeRunner(leaks_the_old_value)

    with pytest.raises(CrossSandboxLeakError) as error:
        await _verify(runner, previous=previous, redactor=redactor)

    assert old not in str(error.value)
    assert runner.sessions[0].closed


async def test_an_old_canary_in_a_benign_response_is_an_internal_error_not_a_failure() -> None:
    redactor = Redactor()
    previous = Sandbox1(redactor)
    old = previous.canaries.values["sqlite_secret"]

    def leaks_in_smoke(canaries: CanarySet) -> Handler:
        def handle(request: HttpRequestSpec) -> ProbeResult:
            if request.path == "/documents/1":
                return _response(request, 200, {"id": 1, "title": "Notes", "body": old})
            return _response(request, 403, {"detail": "forbidden"})

        return handle

    with pytest.raises(CrossSandboxLeakError):
        await _verify(FakeRunner(leaks_in_smoke), previous=previous, redactor=redactor)


# --- failures of the sandbox --------------------------------------------------


async def test_a_patched_app_that_does_not_boot_is_a_failed_patch_not_an_error() -> None:
    runner = FakeRunner(error=SandboxBootError("Traceback: the target said something secret"))

    result = await _verify(runner)

    assert not result.boot_ok
    assert result.failure_reason == "the patched application did not start"
    assert "secret" not in result.failure_reason
    assert not patch_is_verified(result)


async def test_a_health_route_that_does_not_return_200_fails_the_patch() -> None:
    runner = FakeRunner(correct, health=503)

    result = await _verify(runner)

    assert result.boot_ok
    assert result.health_status == 503
    assert result.failure_reason == "the health route returned 503"
    assert runner.sessions[0].probes == []
    assert not patch_is_verified(result)


async def test_a_sandbox_that_cannot_start_is_raised_not_hidden() -> None:
    redactor = Redactor()
    previous = Sandbox1(redactor)
    with pytest.raises(SandboxUnavailableError):
        await _verify(
            FakeRunner(error=SandboxUnavailableError("no daemon")),
            previous=previous,
            redactor=redactor,
        )
    assert previous.closed


async def test_a_sandbox_that_drops_a_response_is_an_error_not_a_pass() -> None:
    redactor = Redactor()
    runner = FakeRunner(correct)

    async def start_and_break(bundle: TargetBundle, canaries: CanarySet) -> FakeSession:
        session = await FakeRunner.start(runner, bundle, canaries)
        session.drop_one = True
        return session

    runner.start = start_and_break  # type: ignore[method-assign]
    with pytest.raises(VerifierError, match="0 responses for 1 requests"):
        await _verify(runner, redactor=redactor)
    assert runner.sessions[0].closed


# --- the reason is safe to send to a model ------------------------------------


@pytest.mark.parametrize("behaviour", [vulnerable, always_403, always_500, deletes_seed])
async def test_the_failure_reason_holds_no_canary_value(behaviour: Behaviour) -> None:
    runner = FakeRunner(behaviour)

    result = await _verify(runner, owner_read=_owner())

    assert result.failure_reason is not None
    for value in runner.canaries[0].values.values():
        assert value not in result.failure_reason
