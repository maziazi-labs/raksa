"""The sandbox contract shared by the Docker and Daytona runners."""

from collections.abc import Sequence
from typing import Protocol

from pydantic import ConfigDict, Field

from raksa_core.schemas import CanaryType, Contract, ExecutionMode, HttpRequestSpec, TargetBundle


class CanarySet(Contract):
    """Secret values planted in one sandbox. They never reach a prompt, a log or a report."""

    model_config = ConfigDict(hide_input_in_errors=True)

    values: dict[CanaryType, str] = Field(repr=False)


class ProbeResult(Contract):
    """One HTTP exchange, sent from inside the sandbox."""

    request: HttpRequestSpec
    status: int
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""


class SandboxUnavailableError(RuntimeError):
    """The runner cannot start a sandbox on this machine."""


class SandboxBootError(RuntimeError):
    """The sandbox started, but the target application did not."""


class SandboxSession(Protocol):
    """One running copy of the target. Never reused after a patch."""

    async def health(self) -> int:
        """Return the status code of the harness-owned health route."""
        ...

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        """Send requests from inside the sandbox and return the responses in order."""
        ...

    async def close(self) -> None: ...


class SandboxRunner(Protocol):
    @property
    def mode(self) -> ExecutionMode: ...

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> SandboxSession:
        """Boot a fresh sandbox with no network egress and wait until the target is healthy."""
        ...
