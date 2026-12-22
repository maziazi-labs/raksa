"""OpenAI-compatible client that only returns validated contracts."""

from typing import Protocol, TypeVar

from raksa_core.schemas import Contract

ContractT = TypeVar("ContractT", bound=Contract)


class StructuredLLM(Protocol):
    """What the agents need from a provider."""

    async def complete(
        self, *, system: str, user: str, response_model: type[ContractT]
    ) -> ContractT:
        """Return a validated `response_model`, or raise if the provider cannot produce one."""
        ...
