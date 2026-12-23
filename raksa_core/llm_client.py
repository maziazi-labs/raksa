"""OpenAI-compatible client that only returns validated contracts.

The client wraps the `openai` SDK with `instructor`, so every response is parsed
into the requested `Contract` before it reaches an agent. An invalid response
gets at most two repair attempts. Transient provider failures (429 and 5xx)
back off exponentially, then the fallback model gets its own attempts. Every
provider failure leaves this module as a single `LLMProviderError` whose text
carries no prompt, response body, key or provider error message.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, cast

import instructor
import openai
from instructor.core import HookName, Hooks, InstructorError
from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam

from raksa_core.schemas import Contract
from raksa_core.settings import Settings

ContractT = TypeVar("ContractT", bound=Contract)

#: How many times an invalid response may be sent back for repair.
MAX_REPAIR_RETRIES = 2
#: Provider calls per model before the model counts as failed.
MAX_PROVIDER_ATTEMPTS = 3
#: Delay before the first backoff; each following retry doubles it.
BACKOFF_BASE_SECONDS = 0.5

__all__ = [
    "LLMCompletion",
    "LLMProviderError",
    "OpenAICompatibleLLM",
    "StructuredLLM",
]


@dataclass(frozen=True, slots=True)
class LLMCompletion[ContractT: Contract]:
    """A validated model output with the usage a trace records.

    `latency_ms` is the end-to-end wall-clock time of the whole `complete` call:
    it includes failed provider attempts, backoff sleeps, repair retries and the
    fallback model when one was used. `model` is the model that answered.
    `input_tokens` and `output_tokens` are cumulative over repair retries and
    are `None` when the provider did not report complete usage for every
    response of the call, so an unknown count is distinguishable from a real
    zero.
    """

    output: ContractT
    model: str
    latency_ms: int
    input_tokens: int | None
    output_tokens: int | None


class StructuredLLM(Protocol):
    """What the agents need from a provider."""

    async def complete(
        self, *, system: str, user: str, response_model: type[ContractT]
    ) -> LLMCompletion[ContractT]:
        """Return a validated `response_model`, or raise `LLMProviderError`."""
        ...


class LLMProviderError(Exception):
    """Every provider failure, with no prompt, key or provider text in it."""


Sleep = Callable[[float], Awaitable[None]]


def _cause_chain(error: BaseException) -> Iterator[BaseException]:
    """Walk an exception and its causes without looping on a cycle."""
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _is_transient(error: BaseException) -> bool:
    """Whether the provider failure is a 429, a 5xx or a connection error."""
    for item in _cause_chain(error):
        if isinstance(item, openai.APIConnectionError):
            return True
        if isinstance(item, openai.APIStatusError):
            return item.status_code == 429 or 500 <= item.status_code <= 599
    return False


def _token_count(usage: Any) -> tuple[int, int] | None:
    """Read `(prompt_tokens, completion_tokens)` from an OpenAI usage object."""
    prompt_tokens = getattr(usage, "prompt_tokens", None)
    completion_tokens = getattr(usage, "completion_tokens", None)
    if isinstance(prompt_tokens, int) and isinstance(completion_tokens, int):
        return prompt_tokens, completion_tokens
    return None


class OpenAICompatibleLLM:
    """`StructuredLLM` backed by the `openai` SDK and `instructor`."""

    def __init__(
        self,
        settings: Settings,
        *,
        client: AsyncOpenAI | None = None,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        raw_client = client or AsyncOpenAI(
            api_key=settings.llm_api_key.get_secret_value(),
            base_url=settings.llm_base_url,
            # The client owns the backoff, so the SDK must not retry on its own.
            max_retries=0,
        )
        self._client = instructor.from_openai(raw_client, mode=instructor.Mode.TOOLS)
        models: list[str] = []
        for name in (settings.llm_model, settings.fallback_model):
            if name and name not in models:
                models.append(name)
        self._models = tuple(models)
        self._sleep = sleep

    async def complete(
        self, *, system: str, user: str, response_model: type[ContractT]
    ) -> LLMCompletion[ContractT]:
        if not self._models:
            raise LLMProviderError("no language model is configured")
        messages: list[ChatCompletionMessageParam] = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        started = time.perf_counter()
        for model in self._models:
            try:
                output, served_model, input_tokens, output_tokens = await self._complete_model(
                    model, messages, response_model
                )
            except (openai.APIError, InstructorError):
                continue
            return LLMCompletion(
                output=output,
                model=served_model,
                latency_ms=round((time.perf_counter() - started) * 1000),
                input_tokens=input_tokens,
                output_tokens=output_tokens,
            )
        raise LLMProviderError("every configured language model failed")

    async def _complete_model(
        self,
        model: str,
        messages: list[ChatCompletionMessageParam],
        response_model: type[ContractT],
    ) -> tuple[ContractT, str, int | None, int | None]:
        for attempt in range(MAX_PROVIDER_ATTEMPTS):
            try:
                return await self._complete_once(model, messages, response_model)
            except (openai.APIError, InstructorError) as error:
                if _is_transient(error) and attempt + 1 < MAX_PROVIDER_ATTEMPTS:
                    await self._sleep(BACKOFF_BASE_SECONDS * 2**attempt)
                    continue
                raise
        raise AssertionError("unreachable: the last attempt returns or raises")

    async def _complete_once(
        self,
        model: str,
        messages: list[ChatCompletionMessageParam],
        response_model: type[ContractT],
    ) -> tuple[ContractT, str, int | None, int | None]:
        totals = [0, 0]
        responses = 0
        usage_complete = True

        def record_usage(response: Any) -> None:
            nonlocal responses, usage_complete
            responses += 1
            counts = _token_count(getattr(response, "usage", None))
            if counts is None:
                usage_complete = False
                return
            totals[0] += counts[0]
            totals[1] += counts[1]

        hooks = Hooks()
        hooks.on(HookName.COMPLETION_RESPONSE, record_usage)
        parsed, completion = await self._client.chat.completions.create_with_completion(
            model=model,
            response_model=response_model,
            messages=messages,
            max_retries=MAX_REPAIR_RETRIES,
            hooks=hooks,
        )
        reported = getattr(completion, "model", None)
        served_model = reported if isinstance(reported, str) and reported else model
        if not responses or not usage_complete:
            return cast(ContractT, parsed), served_model, None, None
        return cast(ContractT, parsed), served_model, totals[0], totals[1]
