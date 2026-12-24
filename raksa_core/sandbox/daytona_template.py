"""Build the Daytona snapshot that the runner starts every sandbox from.

Building is an owner action, and a scan never does it. Run it once after a
change to one of the files in `snapshot.SNAPSHOT_FILES`:

    uv run --env-file .env python -m raksa_core.sandbox.daytona_template

The command is safe to repeat: a snapshot that is ready is not built again, and
one that Daytona put to sleep is woken up.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Final

from raksa_core.sandbox.snapshot import (
    CPU_CORES,
    DISK_GIB,
    DOCKERFILE_NAME,
    ENTRYPOINT,
    EXTRA_COMMANDS,
    MEMORY_GIB,
    SANDBOX_DIR,
    snapshot_name,
)
from raksa_core.settings import get_settings

if TYPE_CHECKING:
    from daytona.v0 import CreateSnapshotParams


FINAL_STATES: Final = frozenset({"active", "error", "build_failed"})
"""The states a snapshot stays in. Every other state is on its way to one of them."""

WAIT_LIMIT: Final = 300.0
"""Seconds to wait for a snapshot that is on its way."""

POLL_INTERVAL: Final = 2.0


class SnapshotBuildError(RuntimeError):
    """The snapshot cannot be used, and a person has to look at it."""


def snapshot_params() -> CreateSnapshotParams:
    """What Daytona needs to build the snapshot."""
    from daytona.v0 import CreateSnapshotParams, Image, Resources

    image = Image.from_dockerfile(SANDBOX_DIR / DOCKERFILE_NAME, strict_context=True)
    return CreateSnapshotParams(
        name=snapshot_name(),
        image=image.dockerfile_commands(list(EXTRA_COMMANDS)),
        entrypoint=list(ENTRYPOINT),
        resources=Resources(cpu=CPU_CORES, memory=MEMORY_GIB, disk=DISK_GIB),
    )


def build_snapshot(client: Any, log: Callable[[str], None]) -> str:
    """Make sure that the account holds the snapshot, ready to use, and return its name.

    `client` is the v0 client of the Daytona SDK.
    """
    from daytona import DaytonaNotFoundError

    name = snapshot_name()
    try:
        snapshot = client.snapshot.get(name)
    except DaytonaNotFoundError:
        log(f"building {name}")
        snapshot = client.snapshot.create(snapshot_params(), on_logs=log)
    if _state_of(snapshot) == "inactive":
        # Daytona puts a snapshot to sleep after two weeks without use.
        log(f"activating {name}")
        snapshot = client.snapshot.activate(name)
    # `create` waits for the end by itself, but `activate` returns at once.
    deadline = time.monotonic() + WAIT_LIMIT
    while (state := _state_of(snapshot)) not in FINAL_STATES:
        if time.monotonic() >= deadline:
            raise SnapshotBuildError(
                f"the snapshot {name} is still {state!r}; run this command again later"
            )
        time.sleep(POLL_INTERVAL)
        snapshot = client.snapshot.get(name)
    if state != "active":
        raise SnapshotBuildError(
            f"the snapshot {name} is {state!r}; delete it in Daytona and build again"
        )
    log(f"{name} is ready")
    return name


def _state_of(snapshot: Any) -> str:
    """The state of a snapshot, as Daytona names it."""
    return str(getattr(snapshot.state, "value", snapshot.state))


def main() -> int:
    """Build the snapshot with the API key of the settings. Returns the exit code."""
    key = get_settings().daytona_api_key.get_secret_value()
    if not key:
        print("DAYTONA_API_KEY is not set", file=sys.stderr)
        return 1
    from daytona import Daytona, DaytonaConfig, DaytonaError

    with Daytona(DaytonaConfig(api_key=key)) as daytona:
        try:
            build_snapshot(daytona.v0, print)
        except (SnapshotBuildError, DaytonaError) as error:
            print(str(error).replace(key, "[REDACTED]"), file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
