"""The structured client runs offline against a fake OpenAI-compatible provider."""

from __future__ import annotations

import json
import logging
import traceback
from collections.abc import Callable
from contextlib import AsyncExitStack
from typing import Any

import httpx2
import pytest
from openai import AsyncOpenAI

from raksa_core.llm_client import LLMProviderError, OpenAICompatibleLLM
from raksa_core.schemas import Contract
from raksa_core.settings import Settings

PRIMARY = "primary/model"
FALLBACK = "fallback/model"
API_KEY = "sk-test-secret-do-not-log"
PROMPT_MARKER = "prompt-secret-do-not-log"
RESPONSE_MARKER = "response-secret-do-not-log"


class Answer(Contract):
    value: int


def _completion(
    model: str,
    arguments: str,
    *,
    prompt_tokens: int = 10,
    completion_tokens: int = 5,
    include_usage: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "created": 0,
        "model": model,
        "choices": [
            {
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "Answer", "arguments": arguments},
                        }
                    ],
                },
            }
        ],
    }
    if include_usage:
        payload["usage"] = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
    return payload


def _valid(model: str, value: int) -> httpx2.Response:
    return httpx2.Response(200, json=_completion(model, json.dumps({"value": value})))


def _invalid(model: str) -> httpx2.Response:
    return httpx2.Response(200, json=_completion(model, "not json"))


def _status(status_code: int, headers: dict[str, str] | None = None) -> httpx2.Response:
    return httpx2.Response(
        status_code,
        headers=headers,
        json={"error": {"message": RESPONSE_MARKER, "type": "provider_error"}},
    )


class FakeProvider:
    """Maps each request to a response and records what the client sent."""

    def __init__(self, handler: Callable[[dict[str, Any]], httpx2.Response]) -> None:
        self._handler = handler
        self.requests: list[dict[str, Any]] = []
        self.delays: list[float] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        self.requests.append(body)
        return self._handler(body)

    async def sleep(self, seconds: float) -> None:
        self.delays.append(seconds)

    @property
    def models(self) -> list[str]:
        return [request["model"] for request in self.requests]


@pytest.fixture
async def fake_llm() -> Any:
    """Build a client wired to a fake provider; close every transport after."""
    stack = AsyncExitStack()

    async def build(
        handler: Callable[[dict[str, Any]], httpx2.Response],
        *,
        model: str = PRIMARY,
        fallback_model: str = FALLBACK,
    ) -> tuple[FakeProvider, OpenAICompatibleLLM]:
        provider = FakeProvider(handler)
        transport = httpx2.MockTransport(provider)
        http = await stack.enter_async_context(httpx2.AsyncClient(transport=transport))
        raw = AsyncOpenAI(
            api_key=API_KEY,
            base_url="http://provider.test/v1",
            max_retries=0,
            http_client=http,
        )
        settings = Settings(
            _env_file=None,
            llm_model=model,
            fallback_model=fallback_model,
            llm_api_key=API_KEY,
        )
        llm = OpenAICompatibleLLM(settings, client=raw, sleep=provider.sleep)
        return provider, llm

    try:
        yield build
    finally:
        await stack.aclose()


async def test_invalid_json_then_valid_is_repaired(
    fake_llm: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    responses = [_invalid(PRIMARY), _valid(PRIMARY, 42)]
    provider, llm = await fake_llm(lambda _body: responses.pop(0))

    result = await llm.complete(system="s", user=PROMPT_MARKER, response_model=Answer)

    assert result.output.value == 42
    assert result.model == PRIMARY
    assert provider.models == [PRIMARY, PRIMARY]
    assert [len(request["messages"]) for request in provider.requests] == [2, 4]
    assert provider.requests[1]["messages"][-1]["role"] == "tool"
    assert result.input_tokens == 20
    assert result.output_tokens == 10
    assert isinstance(result.latency_ms, int)
    assert result.latency_ms >= 0
    assert PROMPT_MARKER not in caplog.text
    assert API_KEY not in caplog.text


async def test_invalid_output_stops_after_two_repair_retries(fake_llm: Any) -> None:
    provider, llm = await fake_llm(lambda _body: _invalid(PRIMARY), fallback_model="")

    with pytest.raises(LLMProviderError):
        await llm.complete(system="s", user="u", response_model=Answer)

    # One initial call plus at most two repair retries.
    assert len(provider.requests) == 3


async def test_429_backs_off_then_succeeds_without_leaking(
    fake_llm: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    responses = [_status(429), _valid(PRIMARY, 7)]
    provider, llm = await fake_llm(lambda _body: responses.pop(0))

    result = await llm.complete(system="s", user=PROMPT_MARKER, response_model=Answer)

    assert result.output.value == 7
    assert provider.models == [PRIMARY, PRIMARY]
    assert provider.delays == [1.0]
    assert result.input_tokens == 10
    assert result.output_tokens == 5
    assert PROMPT_MARKER not in caplog.text
    assert API_KEY not in caplog.text


@pytest.mark.parametrize(
    ("header", "expected_delay"),
    [
        ("2", 2.0),
        ("10", 4.0),
        ("0", 0.5),
        ("not-a-number", 1.0),
    ],
)
async def test_429_honors_clamped_retry_after_header(
    fake_llm: Any, header: str, expected_delay: float
) -> None:
    responses = [_status(429, headers={"Retry-After": header}), _valid(PRIMARY, 11)]
    provider, llm = await fake_llm(lambda _body: responses.pop(0))

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 11
    assert provider.models == [PRIMARY, PRIMARY]
    assert provider.delays == [expected_delay]


async def test_429_without_header_backs_off_one_then_two_seconds(fake_llm: Any) -> None:
    responses = [_status(429), _status(429), _valid(PRIMARY, 12)]
    provider, llm = await fake_llm(lambda _body: responses.pop(0))

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 12
    assert provider.delays == [1.0, 2.0]


async def test_5xx_backs_off_exponentially_then_succeeds(fake_llm: Any) -> None:
    responses = [_status(500), _status(503), _valid(PRIMARY, 8)]
    provider, llm = await fake_llm(lambda _body: responses.pop(0))

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 8
    assert provider.delays == [1.0, 2.0]


async def test_primary_down_switches_to_the_fallback_model(fake_llm: Any) -> None:
    def handler(body: dict[str, Any]) -> httpx2.Response:
        if body["model"] == PRIMARY:
            return _status(503)
        return _valid(FALLBACK, 99)

    provider, llm = await fake_llm(handler)

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 99
    assert result.model == FALLBACK
    assert provider.models == [PRIMARY, PRIMARY, PRIMARY, FALLBACK]
    assert provider.delays == [1.0, 2.0]


async def test_a_non_retryable_error_switches_to_the_fallback_model(
    fake_llm: Any,
) -> None:
    def handler(body: dict[str, Any]) -> httpx2.Response:
        if body["model"] == PRIMARY:
            return _status(401)
        return _valid(FALLBACK, 5)

    provider, llm = await fake_llm(handler)

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 5
    assert result.model == FALLBACK
    assert provider.models == [PRIMARY, FALLBACK]
    assert provider.delays == []


async def test_both_models_down_raises_one_safe_error(
    fake_llm: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    provider, llm = await fake_llm(lambda _body: _status(503))

    with pytest.raises(LLMProviderError) as raised:
        await llm.complete(system="s", user=PROMPT_MARKER, response_model=Answer)

    error = raised.value
    assert provider.models == [PRIMARY, PRIMARY, PRIMARY, FALLBACK, FALLBACK, FALLBACK]
    assert provider.delays == [1.0, 2.0, 1.0, 2.0]
    rendered = "".join(traceback.format_exception(error))
    assert PROMPT_MARKER not in str(error)
    assert API_KEY not in str(error)
    assert PROMPT_MARKER not in rendered
    assert API_KEY not in rendered
    assert PROMPT_MARKER not in caplog.text
    assert API_KEY not in caplog.text
    assert RESPONSE_MARKER not in caplog.text
    assert error.__cause__ is None
    assert error.__context__ is None


@pytest.mark.parametrize(
    ("handler_error", "failure_class", "status_code"),
    [
        (_status(429), "rate_limit_429", 429),
        (_status(503), "upstream_5xx", 503),
        (_status(401), "non_retryable_api_error", 401),
    ],
)
async def test_provider_failures_log_only_safe_classification(
    fake_llm: Any,
    caplog: pytest.LogCaptureFixture,
    handler_error: httpx2.Response,
    failure_class: str,
    status_code: int | None,
) -> None:
    caplog.set_level(logging.DEBUG)
    _provider, llm = await fake_llm(lambda _body: handler_error, fallback_model="")

    with pytest.raises(LLMProviderError):
        await llm.complete(system="s", user=PROMPT_MARKER, response_model=Answer)

    failures = [record for record in caplog.records if hasattr(record, "failure_class")]
    assert failures
    for record in failures:
        assert record.failure_class == failure_class
        assert record.status_code == status_code
        assert record.model == PRIMARY
        assert record.attempt in {1, 2, 3}
        assert PROMPT_MARKER not in record.getMessage()
        assert API_KEY not in record.getMessage()
        assert RESPONSE_MARKER not in record.getMessage()
    assert PROMPT_MARKER not in caplog.text
    assert API_KEY not in caplog.text
    assert RESPONSE_MARKER not in caplog.text


async def test_connection_timeout_is_classified(
    fake_llm: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    def handler(_body: dict[str, Any]) -> httpx2.Response:
        raise httpx2.ConnectTimeout("timed out")

    _provider, llm = await fake_llm(handler, fallback_model="")

    with pytest.raises(LLMProviderError):
        await llm.complete(system="s", user="u", response_model=Answer)

    failures = [record for record in caplog.records if hasattr(record, "failure_class")]
    assert failures
    assert {record.failure_class for record in failures} == {"connection_timeout"}
    assert {record.status_code for record in failures} == {None}


async def test_instructor_error_hands_off_to_the_fallback_model(
    fake_llm: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    def handler(body: dict[str, Any]) -> httpx2.Response:
        if body["model"] == PRIMARY:
            return _invalid(PRIMARY)
        return _valid(FALLBACK, 21)

    provider, llm = await fake_llm(handler)

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 21
    assert result.model == FALLBACK
    assert provider.models == [PRIMARY, PRIMARY, PRIMARY, FALLBACK]
    failures = [record for record in caplog.records if hasattr(record, "failure_class")]
    assert {record.failure_class for record in failures} == {"schema_validation"}
    assert {record.status_code for record in failures} == {None}


async def test_no_model_configured_is_a_provider_error(fake_llm: Any) -> None:
    provider, llm = await fake_llm(lambda _body: _status(500), model="", fallback_model="")

    with pytest.raises(LLMProviderError):
        await llm.complete(system="s", user="u", response_model=Answer)

    assert provider.requests == []


async def test_missing_usage_is_none_not_zero(fake_llm: Any) -> None:
    response = httpx2.Response(
        200,
        json=_completion(PRIMARY, json.dumps({"value": 3}), include_usage=False),
    )
    _provider, llm = await fake_llm(lambda _body: response)

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 3
    assert result.input_tokens is None
    assert result.output_tokens is None


async def test_reported_zero_usage_stays_zero(fake_llm: Any) -> None:
    response = httpx2.Response(
        200,
        json=_completion(
            PRIMARY,
            json.dumps({"value": 3}),
            prompt_tokens=0,
            completion_tokens=0,
        ),
    )
    _provider, llm = await fake_llm(lambda _body: response)

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.input_tokens == 0
    assert result.output_tokens == 0


async def test_partially_reported_usage_across_repairs_is_none(fake_llm: Any) -> None:
    responses = [_invalid(PRIMARY), _valid(PRIMARY, 4)]
    payload = json.loads(responses[1].content)
    del payload["usage"]
    responses[1] = httpx2.Response(200, json=payload)
    provider, llm = await fake_llm(lambda _body: responses.pop(0))

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 4
    assert len(provider.requests) == 2
    assert result.input_tokens is None
    assert result.output_tokens is None


async def test_usage_with_only_prompt_tokens_is_none(fake_llm: Any) -> None:
    payload = _completion(PRIMARY, json.dumps({"value": 4}))
    payload["usage"] = {"prompt_tokens": 4}
    _provider, llm = await fake_llm(lambda _body: httpx2.Response(200, json=payload))

    result = await llm.complete(system="s", user="u", response_model=Answer)

    assert result.output.value == 4
    assert result.input_tokens is None
    assert result.output_tokens is None
