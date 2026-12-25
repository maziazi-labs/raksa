"""What each execution mode isolates, in one sentence.

A report, the API and the dashboard show these sentences next to the mode, so
the wording lives in one place and never claims more than the runner does. A
Daytona sandbox is described by what the launcher sets up in it, and not by the
technology of the host, which Raksa cannot check.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from raksa_core.schemas import ExecutionMode

ISOLATION_LABELS: Final[Mapping[ExecutionMode, str]] = MappingProxyType(
    {
        "LIVE_DOCKER_SANDBOX": (
            "The target ran in a local Docker container with no network, no capabilities, "
            "a read-only root filesystem, and limits on memory and processes."
        ),
        "LIVE_DAYTONA_SANDBOX": (
            "The target ran in a Daytona cloud sandbox as an unprivileged user, in its own "
            "network namespace with only a loopback interface, and with limits on memory "
            "and processes."
        ),
        "DEGRADED_STATIC_ONLY": (
            "The target did not run: no sandbox was used, and only the static checks apply."
        ),
    }
)
"""The isolation sentence of every execution mode."""
