"""Tests for promoting smoke requests that passed before the patch."""

from collections.abc import Sequence
from dataclasses import dataclass

import pytest

from raksa_core.baseline import (
    NO_BASELINE_SMOKE_TESTS,
    BaselineResult,
    PromotedSmoke,
    cap_verdict,
    promote_smoke_requests,
    response_shape,
)
from raksa_core.sandbox.base import ProbeResult
from raksa_core.schemas import HttpRequestSpec, Verdict


@dataclass(frozen=True)
class _Reply:
    status: int = 200
    body: str = '{"status": "ok"}'


class _Session:
    """A sandbox session that answers one probe call with canned replies."""

    def __init__(self, replies: Sequence[_Reply], *, drop_last: bool = False) -> None:
        self.replies = list(replies)
        self.drop_last = drop_last
        self.calls: list[list[HttpRequestSpec]] = []

    async def health(self) -> int:
        return 200

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        self.calls.append(list(requests))
        assert len(self.replies) == len(requests)
        results = [
            ProbeResult(request=spec, status=reply.status, body=reply.body)
            for spec, reply in zip(requests, self.replies, strict=True)
        ]
        if self.drop_last:
            results.pop()
        return results

    async def close(self) -> None:
        pass


def _spec(path: str = "/health") -> HttpRequestSpec:
    return HttpRequestSpec(method="GET", path=path)


async def test_every_candidate_is_probed_twice_and_the_first_response_is_kept() -> None:
    """A stable 2xx becomes the baseline response for the later comparison."""
    spec = _spec()
    session = _Session([_Reply(body='{"id": 1}'), _Reply(body='{"id": 2}')])

    result = await promote_smoke_requests(session, llm_smoke_requests=[spec])

    assert session.calls == [[spec, spec]]
    assert len(result.promoted) == 1
    assert result.promoted[0].request == spec
    assert result.promoted[0].response.body == '{"id": 1}'
    assert result.requests == (spec,)
    assert result.responses == (result.promoted[0].response,)


async def test_a_404_is_not_promoted() -> None:
    session = _Session([_Reply(404, "not found"), _Reply(404, "not found")])

    result = await promote_smoke_requests(session, llm_smoke_requests=[_spec("/missing")])

    assert result == BaselineResult()
    assert cap_verdict("PATCHED_VERIFIED", result) == (
        "NEEDS_HUMAN_REVIEW",
        NO_BASELINE_SMOKE_TESTS,
    )


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (_Reply(200), _Reply(500)),
        (_Reply(200, '{"items": []}'), _Reply(200, '{"items": [{"id": 1}]}')),
        (_Reply(200, '{"a": 1}'), _Reply(200, '{"b": 1}')),
        (_Reply(200, '{"a": "one"}'), _Reply(200, '{"a": 1}')),
        (_Reply(200, "ok"), _Reply(200, "changed")),
    ],
)
async def test_an_unstable_response_is_dropped(first: _Reply, second: _Reply) -> None:
    """A different status or JSON shape between the two runs is not a baseline."""
    good = _spec("/stable")
    unstable = _spec("/unstable")
    session = _Session(
        [
            _Reply(200, '{"ok": true}'),
            _Reply(200, '{"ok": true}'),
            first,
            second,
        ]
    )

    result = await promote_smoke_requests(session, llm_smoke_requests=[good, unstable])

    assert result.requests == (good,)


@pytest.mark.parametrize("status", [0, 199, 300, 404, 500])
async def test_only_2xx_responses_are_promoted(status: int) -> None:
    ok = _spec("/ok")
    bad = _spec("/bad")
    session = _Session(
        [
            _Reply(201, "created"),
            _Reply(201, "created"),
            _Reply(status, "error"),
            _Reply(status, "error"),
        ]
    )

    result = await promote_smoke_requests(session, llm_smoke_requests=[ok, bad])

    assert result.requests == (ok,)


async def test_an_empty_list_body_is_promoted_when_stable() -> None:
    """An empty JSON list is a valid baseline, distinct from a list with items."""
    session = _Session([_Reply(200, "[]"), _Reply(200, "[]")])

    result = await promote_smoke_requests(session, llm_smoke_requests=[_spec("/invoices")])

    assert len(result.promoted) == 1
    assert result.promoted[0].response.body == "[]"
    assert response_shape("[]") != response_shape('[{"id": 1}]')
    assert response_shape("[]") == response_shape("[]")


async def test_an_empty_list_of_candidates_promotes_nothing() -> None:
    session = _Session([])

    result = await promote_smoke_requests(session)

    assert session.calls == []
    assert result == BaselineResult()


async def test_fixture_and_config_requests_win_over_llm_requests() -> None:
    """Curated smoke requests are used instead of the ones the LLM wrote."""
    fixture_spec = _spec("/invoices/1")
    config_spec = _spec("/health")
    llm_spec = _spec("/llm-only")
    session = _Session([_Reply() for _ in range(4)])

    result = await promote_smoke_requests(
        session,
        fixture_smoke_requests=[fixture_spec],
        config_smoke_requests=[config_spec],
        llm_smoke_requests=[llm_spec],
    )

    assert session.calls == [[fixture_spec, fixture_spec, config_spec, config_spec]]
    assert result.requests == (fixture_spec, config_spec)


async def test_llm_requests_are_used_when_no_curated_list_exists() -> None:
    llm_spec = _spec("/llm-only")
    session = _Session([_Reply(), _Reply()])

    result = await promote_smoke_requests(session, llm_smoke_requests=[llm_spec])

    assert result.requests == (llm_spec,)


@pytest.mark.parametrize(
    "verdict",
    ["PASS_NO_EXPLOIT_CONFIRMED", "PATCHED_VERIFIED"],
)
async def test_zero_promoted_requests_caps_verdicts_that_claim_the_app_works(
    verdict: Verdict,
) -> None:
    """No baseline means no verdict that claims the app still worked."""
    session = _Session([_Reply(404, "not found"), _Reply(404, "not found")])
    result = await promote_smoke_requests(session, llm_smoke_requests=[_spec("/missing")])

    assert cap_verdict(verdict, result) == ("NEEDS_HUMAN_REVIEW", NO_BASELINE_SMOKE_TESTS)


def test_a_confirmed_exploit_survives_without_a_baseline() -> None:
    """A captured canary proves an exploit independently of the smoke baseline."""
    assert cap_verdict("BLOCKED_EXPLOIT_CONFIRMED", BaselineResult()) == (
        "BLOCKED_EXPLOIT_CONFIRMED",
        None,
    )


def test_a_degraded_verdict_is_not_turned_into_needs_human_review() -> None:
    assert cap_verdict("ERROR_DEGRADED", BaselineResult()) == ("ERROR_DEGRADED", None)


def test_promoted_requests_leave_the_verdict_alone() -> None:
    spec = _spec()
    promoted = BaselineResult(
        promoted=(
            PromotedSmoke(
                request=spec,
                response=ProbeResult(request=spec, status=200, body='{"ok": true}'),
            ),
        )
    )
    assert cap_verdict("PATCHED_VERIFIED", promoted, review_reason="existing") == (
        "PATCHED_VERIFIED",
        "existing",
    )


async def test_a_short_probe_result_fails_closed() -> None:
    session = _Session([_Reply(), _Reply()], drop_last=True)
    with pytest.raises(RuntimeError, match="baseline probe returned"):
        await promote_smoke_requests(session, llm_smoke_requests=[_spec()])


async def test_a_deeply_nested_body_does_not_break_the_baseline() -> None:
    """A body too deep for JSON parsing is handled as text, not as an exception."""
    deep = "[" * 2000 + "]" * 2000
    assert response_shape(deep) == ("text", deep)
    session = _Session([_Reply(200, deep), _Reply(200, deep)])

    result = await promote_smoke_requests(session, llm_smoke_requests=[_spec()])

    assert len(result.promoted) == 1
