"""Tests for the oracle that tells whether a benign request still works after the patch."""

import json

import pytest

from raksa_core.oracles import smoke_response_is_equivalent
from raksa_core.sandbox.base import ProbeResult
from raksa_core.schemas import HttpRequestSpec

TOO_DEEP = "[" * 200_000 + "]" * 200_000
"""Valid JSON that the parser refuses with a RecursionError."""

TOO_LONG_NUMBER = "1" * 5_000
"""Valid JSON that the parser refuses with a ValueError that is not a JSONDecodeError."""


def _response(body: object, status: int = 200) -> ProbeResult:
    """Build a response. A string is sent as it is, anything else as JSON."""
    text = body if isinstance(body, str) else json.dumps(body)
    return ProbeResult(
        request=HttpRequestSpec(method="GET", path="/invoices"), status=status, body=text
    )


@pytest.mark.parametrize("status", [0, 199, 300, 302, 401, 403, 404, 500])
def test_a_status_outside_2xx_is_a_failure(status: int) -> None:
    """The patch that denies everyone stops the exploit and breaks the product."""
    body = {"id": 1}

    assert not smoke_response_is_equivalent(_response(body), _response(body, status))


def test_a_baseline_that_did_not_work_proves_nothing() -> None:
    body = {"detail": "forbidden"}

    assert not smoke_response_is_equivalent(_response(body, 403), _response(body))


@pytest.mark.parametrize("body", ["", " \r\n\t"])
@pytest.mark.parametrize("baseline", ["pong", '{"id": 1}'])
def test_an_empty_body_is_a_failure(baseline: str, body: str) -> None:
    assert not smoke_response_is_equivalent(_response(baseline), _response(body))


@pytest.mark.parametrize(
    ("baseline", "patched"),
    [
        pytest.param({"id": 1, "total": 9}, {"id": 1}, id="a dict that lost a key"),
        pytest.param({"id": 1}, {"detail": "forbidden"}, id="a dict with other keys"),
        pytest.param({"id": 1}, {}, id="a dict that became empty"),
        pytest.param({"id": 1}, [{"id": 1}], id="a dict that became a list"),
        pytest.param([{"id": 1}], {"id": 1}, id="a list that became a dict"),
        pytest.param([], {}, id="an empty list that became a dict"),
        pytest.param({"id": 1}, None, id="a dict that became null"),
        pytest.param(True, 1, id="a bool that became a number"),
        pytest.param([{"id": 1}], [], id="a list of dicts that became empty"),
        pytest.param([1, 2], [], id="a list of numbers that became empty"),
        pytest.param([{"id": 1, "total": 9}], [{"id": 1}], id="a first item that lost a key"),
        pytest.param([{"id": 1}], ["id"], id="a first item that is not a dict any more"),
    ],
)
def test_a_changed_json_shape_is_a_failure(baseline: object, patched: object) -> None:
    assert not smoke_response_is_equivalent(_response(baseline), _response(patched))


@pytest.mark.parametrize(
    "patched",
    [
        pytest.param("<h1>Forbidden</h1>", id="html"),
        pytest.param('{"id": 1', id="cut off"),
        pytest.param(TOO_DEEP, id="too deep"),
        pytest.param(TOO_LONG_NUMBER, id="too long number"),
    ],
)
def test_a_json_response_that_cannot_be_read_as_json_any_more_is_a_failure(patched: str) -> None:
    assert not smoke_response_is_equivalent(_response({"id": 1}), _response(patched))


@pytest.mark.parametrize(
    "baseline",
    [
        pytest.param(TOO_DEEP, id="too deep"),
        pytest.param(TOO_LONG_NUMBER, id="too long number"),
    ],
)
def test_a_json_baseline_that_cannot_be_read_is_a_failure(baseline: str) -> None:
    """A comparison that did not run is never a pass, not even for the same body."""
    assert not smoke_response_is_equivalent(_response(baseline), _response(baseline))


@pytest.mark.parametrize(
    ("baseline", "patched"),
    [
        pytest.param(
            {"id": 1, "at": "10:00"}, {"id": 2, "at": "10:05"}, id="a dict with other values"
        ),
        pytest.param({"id": 1}, {"id": 1, "tenant": "a"}, id="a dict with one more key"),
        pytest.param({"note": None}, {"note": "paid"}, id="a null that got a value"),
        pytest.param({"items": [1]}, {"items": []}, id="a nested value that changed"),
        pytest.param([{"id": 1}], [{"id": 7, "tenant": "a"}], id="a first item with one more key"),
        pytest.param([{"id": 1}, {"id": 2}], [{"id": 1}], id="a shorter list"),
        pytest.param([], [], id="a list that was empty before"),
        pytest.param([], [{"id": 1}], id="an empty list that got an item"),
        pytest.param([None], ["a"], id="a list of scalars with other values"),
        pytest.param(1, 1.5, id="another number"),
        pytest.param("pong", "still here", id="a text body with other text"),
    ],
)
def test_a_response_that_kept_its_shape_is_equivalent(baseline: object, patched: object) -> None:
    """Ids and timestamps change between two runs, so values are ignored."""
    assert smoke_response_is_equivalent(_response(baseline), _response(patched))


def test_another_2xx_status_is_equivalent() -> None:
    assert smoke_response_is_equivalent(_response({"id": 1}, 200), _response({"id": 2}, 201))
