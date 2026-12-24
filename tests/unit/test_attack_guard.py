"""The guard keeps an unsafe attack plan from running.

An LLM can prove an IDOR by logging in as tenant B, whose token sits in the
source. That is a legitimate read, not an exploit, so the guard removes the
credential and lets the harness set tenant A's own credentials.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from raksa_core.attack_guard import (
    DYNAMIC_ROUTE,
    DroppedRequest,
    GuardLimits,
    validate_attack_plan,
)
from raksa_core.schemas import AttackPlan, EndpointInfo, HttpAttackSpec, HttpRequestSpec

# A placeholder, not a credential: no secret scanner may read it as one.
SECOND_VALUE = "placeholder-not-a-real-credential"

ROUTES = [
    EndpointInfo(
        file="app.py", line=10, method="GET", path="/users/{user_id}", handler="read_user"
    ),
    EndpointInfo(file="app.py", line=20, method="POST", path="/users", handler="create_user"),
]


def _attack(**overrides: Any) -> HttpAttackSpec:
    fields: dict[str, Any] = {
        "method": "GET",
        "path": "/users/42",
        "headers": {"Authorization": f"Bearer {SECOND_VALUE}"},
        "query": {},
        "body": None,
        "vuln_class": "idor",
        "target_canary_type": "tenant_b",
    }
    fields.update(overrides)
    return HttpAttackSpec(**fields)


def _plan(*attacks: HttpAttackSpec, smoke: list[HttpRequestSpec] | None = None) -> AttackPlan:
    return AttackPlan(attacks=list(attacks), benign_smoke_requests=smoke or [])


def _drops() -> tuple[list[DroppedRequest], Any]:
    drops: list[DroppedRequest] = []
    return drops, drops.append


def _reasons(drops: list[DroppedRequest]) -> list[str]:
    return [drop.reason for drop in drops]


def test_the_tenant_b_token_is_removed_from_an_idor_attack() -> None:
    plan = _plan(_attack())
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert len(guarded.attacks) == 1
    assert guarded.attacks[0].headers == {}
    assert SECOND_VALUE not in str(guarded.model_dump())


def test_a_cookie_is_removed_from_an_idor_attack() -> None:
    plan = _plan(_attack(headers={"Cookie": f"session={SECOND_VALUE}"}))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert guarded.attacks[0].headers == {}


def test_a_token_parameter_is_removed_from_an_idor_attack() -> None:
    plan = _plan(_attack(query={"access_token": SECOND_VALUE, "page": "2"}))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert guarded.attacks[0].query == {"page": "2"}


def test_a_token_field_is_removed_from_the_body_of_an_idor_attack() -> None:
    plan = _plan(
        _attack(
            method="POST",
            path="/users",
            headers={},
            body={"name": "mallory", "nested": {"api_key": SECOND_VALUE}},
        )
    )
    guarded = validate_attack_plan(plan, routes=ROUTES)
    body = guarded.attacks[0].body
    assert body == {"name": "mallory", "nested": {}}


def test_a_token_in_the_query_of_the_path_is_removed_from_an_idor_attack() -> None:
    plan = _plan(_attack(path="/users/42?access_token=" + SECOND_VALUE))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert len(guarded.attacks) == 1
    assert guarded.attacks[0].path == "/users/42"
    assert SECOND_VALUE not in str(guarded.model_dump())


def test_the_other_parameters_of_the_path_are_kept() -> None:
    plan = _plan(_attack(path="/users/42?page=2&access_token=" + SECOND_VALUE))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert guarded.attacks[0].path == "/users/42?page=2"


def test_the_fragment_of_the_path_is_dropped_from_an_idor_attack() -> None:
    plan = _plan(_attack(path="/users/42#section"))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert guarded.attacks[0].path == "/users/42"


def test_every_removed_credential_is_counted_in_the_trace(
    caplog: pytest.LogCaptureFixture,
) -> None:
    plan = _plan(
        _attack(
            method="POST",
            path="/users",
            headers={},
            body={"name": "mallory", "nested": {"api_key": SECOND_VALUE}},
        )
    )
    with caplog.at_level(logging.INFO, logger="raksa.core.attack_guard"):
        validate_attack_plan(plan, routes=ROUTES)
    assert any(record.removed_credentials == 1 for record in caplog.records)


def test_the_credential_of_a_sql_injection_attack_is_kept() -> None:
    """Only an idor attack loses its credential: the others need theirs."""
    plan = _plan(
        _attack(
            method="GET",
            path="/users/42",
            vuln_class="sqli",
            target_canary_type="sqlite_secret",
        )
    )
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert guarded.attacks[0].headers == {"Authorization": f"Bearer {SECOND_VALUE}"}


def test_an_attack_for_a_route_that_does_not_exist_is_dropped() -> None:
    plan = _plan(_attack(path="/admin/secret"))
    drops, on_drop = _drops()
    guarded = validate_attack_plan(plan, routes=ROUTES, on_drop=on_drop)
    assert guarded.attacks == []
    assert _reasons(drops) == ["unknown_route"]


def test_an_attack_for_a_known_route_is_kept() -> None:
    plan = _plan(_attack(path="/users/42"))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert len(guarded.attacks) == 1


def test_an_attack_for_a_route_with_a_path_parameter_is_kept() -> None:
    plan = _plan(_attack(path="/users/42"))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert guarded.attacks[0].path == "/users/42"


def test_an_attack_is_kept_when_a_known_route_is_dynamic() -> None:
    routes = [
        EndpointInfo(file="app.py", line=10, method="GET", path=DYNAMIC_ROUTE, handler="read"),
    ]
    plan = _plan(_attack(path="/whatever/42"))
    guarded = validate_attack_plan(plan, routes=routes)
    assert len(guarded.attacks) == 1


def test_an_attack_is_kept_when_a_known_route_has_a_dynamic_method() -> None:
    routes = [
        EndpointInfo(
            file="app.py", line=10, method="<dynamic>", path="/users/{user_id}", handler="h"
        ),
    ]
    plan = _plan(_attack(path="/users/42"))
    guarded = validate_attack_plan(plan, routes=routes)
    assert len(guarded.attacks) == 1


def test_an_attack_is_kept_when_no_route_is_known() -> None:
    plan = _plan(_attack(path="/whatever/42"))
    guarded = validate_attack_plan(plan)
    assert len(guarded.attacks) == 1


def test_an_absolute_url_is_dropped() -> None:
    plan = _plan(_attack(path="https://attacker.example/collect"))
    drops, on_drop = _drops()
    guarded = validate_attack_plan(plan, routes=ROUTES, on_drop=on_drop)
    assert guarded.attacks == []
    assert _reasons(drops) == ["absolute_url"]


def test_a_protocol_relative_url_is_dropped() -> None:
    plan = _plan(_attack(path="//attacker.example/collect"))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert guarded.attacks == []


def test_an_oversized_body_is_dropped() -> None:
    plan = _plan(_attack(method="POST", path="/users", headers={}, body={"blob": "x" * 100_000}))
    drops, on_drop = _drops()
    guarded = validate_attack_plan(plan, routes=ROUTES, on_drop=on_drop)
    assert guarded.attacks == []
    assert _reasons(drops) == ["body_too_large"]


def test_more_attacks_than_the_limit_are_dropped() -> None:
    attacks = [_attack(path=f"/users/{index}") for index in range(10)]
    drops, on_drop = _drops()
    guarded = validate_attack_plan(plan := _plan(*attacks), routes=ROUTES, on_drop=on_drop)
    assert len(guarded.attacks) == 8
    assert _reasons(drops) == ["request_limit"] * 2
    assert plan.attacks == attacks


def test_the_limit_of_the_attacks_can_be_changed() -> None:
    attacks = [_attack(path=f"/users/{index}") for index in range(3)]
    guarded = validate_attack_plan(
        _plan(*attacks), routes=ROUTES, limits=GuardLimits(max_attacks=1)
    )
    assert len(guarded.attacks) == 1


def test_more_smoke_requests_than_the_limit_are_dropped() -> None:
    smoke = [HttpRequestSpec(method="GET", path="/users/1") for _ in range(6)]
    drops, on_drop = _drops()
    guarded = validate_attack_plan(_plan(smoke=smoke), routes=ROUTES, on_drop=on_drop)
    assert len(guarded.benign_smoke_requests) == 4
    assert _reasons(drops) == ["request_limit"] * 2


def test_a_dropped_request_is_reported_in_the_trace(caplog: pytest.LogCaptureFixture) -> None:
    plan = _plan(_attack(path="/admin/secret"))
    with caplog.at_level(logging.WARNING, logger="raksa.core.attack_guard"):
        validate_attack_plan(plan, routes=ROUTES)
    assert "unknown_route" in caplog.text
    assert any(record.drop_reason == "unknown_route" for record in caplog.records)


def test_the_kept_plan_holds_the_requests_that_may_run() -> None:
    plan = _plan(_attack(path="/users/42"), _attack(path="/admin/secret"))
    guarded = validate_attack_plan(plan, routes=ROUTES)
    assert [attack.path for attack in guarded.attacks] == ["/users/42"]
