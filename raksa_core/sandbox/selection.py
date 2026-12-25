"""Choose the sandbox runners of a scan, and say why the others were left out.

The order is fixed: Daytona when its key is set, then Docker when this is not
the public demo and the daemon answers. When neither is left, the scan runs
static-only and says so with `SANDBOX_UNAVAILABLE`. A forced preference
removes the other runner; a forced runner that is not available leaves nothing.

Selection reads the settings and asks the Docker daemon whether it answers. It
creates no sandbox and never starts a target. The scan tries the candidates in
order and goes to the next one only when a runner raises
`SandboxUnavailableError` before its target starts; it never switches runners in
the middle of a scan.

The public demo never has Docker as a candidate: that would run the code of
strangers on the host of the API.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from raksa_core.schemas import ExecutionMode
from raksa_core.settings import Settings

__all__ = ["DAYTONA_MODE", "DOCKER_MODE", "Selection", "select_runner"]

DAYTONA_MODE: ExecutionMode = "LIVE_DAYTONA_SANDBOX"
DOCKER_MODE: ExecutionMode = "LIVE_DOCKER_SANDBOX"


@dataclass(frozen=True, slots=True)
class Selection:
    """The runners to try, in order, and the reason for every runner left out.

    Every live mode is in exactly one of the two fields. The reasons are fixed
    sentences: no key, no path and no error text of a provider is in them.
    """

    candidates: tuple[ExecutionMode, ...]
    """Live execution modes, best first. Empty means `DEGRADED_STATIC_ONLY`."""

    skipped: tuple[tuple[ExecutionMode, str], ...]
    """`(mode, reason)` for every live mode that is not a candidate."""


def select_runner(settings: Settings, docker_available: Callable[[], bool]) -> Selection:
    """Order the runners that may run this scan.

    `docker_available` is asked only when Docker could still be a candidate, so
    the public demo and a forced Daytona never touch the daemon. A check that
    raises counts as "no daemon", and the reason says that it did not answer or
    raised.
    """
    candidates: list[ExecutionMode] = []
    skipped: list[tuple[ExecutionMode, str]] = []

    daytona_refusal = _daytona_refusal(settings)
    if daytona_refusal is None:
        candidates.append(DAYTONA_MODE)
    else:
        skipped.append((DAYTONA_MODE, daytona_refusal))

    docker_refusal = _docker_refusal(settings, docker_available)
    if docker_refusal is None:
        candidates.append(DOCKER_MODE)
    else:
        skipped.append((DOCKER_MODE, docker_refusal))

    return Selection(candidates=tuple(candidates), skipped=tuple(skipped))


def _daytona_refusal(settings: Settings) -> str | None:
    if settings.sandbox_preference == "docker":
        return "RAKSA_SANDBOX_PREFERENCE forces docker."
    if not settings.daytona_api_key.get_secret_value().strip():
        return "DAYTONA_API_KEY is not set."
    return None


def _docker_refusal(settings: Settings, docker_available: Callable[[], bool]) -> str | None:
    if settings.public_demo:
        return "Docker never runs on the host of the public demo."
    if settings.sandbox_preference == "daytona":
        return "RAKSA_SANDBOX_PREFERENCE forces daytona."
    try:
        answers = docker_available()
    except Exception:
        answers = False
    if not answers:
        return "The Docker daemon does not answer, or its check raised."
    return None
