"""What the Docker and the Daytona runner have in common.

Both runners start the same boot script, talk to the same probe and check the
names of the bundle the same way, so the two sandboxes cannot drift apart.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Final

from raksa_core.sandbox.base import CanarySet, SandboxBootError
from raksa_core.sandbox.canary import canary_env

BOOT_SCRIPT: Final = "/opt/raksa/_raksa_boot.py"
"""The boot script inside the image."""

PROBE_SCRIPT: Final = "/opt/raksa/_raksa_probe.py"
"""The probe script inside the image."""

HEALTH_PATH: Final = "/__raksa_health"
"""The health route of the harness.

The boot script owns this path. It is written here as well because the boot
script runs inside the image, where ``raksa_core`` does not exist, and the
runner must not import it: the core package has to stay free of FastAPI.
"""

APP_PATH: Final = "/app"
"""Where the bundle is mounted."""

LABEL_KEY: Final = "raksa"
"""The label of every sandbox of raksa."""

LABEL_SANDBOX: Final = "raksa.sandbox"
"""The label that names one sandbox."""

SEED_FILENAME: Final = "seed.py"
"""The seed of the target.

The boot script looks for the seed in the working directory of the process,
and the working directory of the sandbox is ``/tmp``. The seed of the bundle
is therefore mounted there, next to the target, and not inside the read-only
``/app``.
"""

DEFAULT_BOOT_TIMEOUT: Final = 60.0
"""How long the target has to answer on the health route."""

PROBE_REQUEST_TIMEOUT: Final = 5.0
"""The deadline of one request of the probe."""

POLL_INTERVAL: Final = 0.25
"""How long the runner waits between two health checks."""

MESSAGE_LIMIT: Final = 200
"""How much of a message of the target reaches the report."""


def file_in(root: Path, name: str) -> Path:
    """The path of one file of the bundle inside the directory of the target.

    A name that leaves the directory is refused: the bundle is untrusted
    input, and a file of the bundle never decides where it is written.
    """
    parts = PurePosixPath(name).parts
    if not parts or PurePosixPath(name).is_absolute():
        raise SandboxBootError(f"the bundle holds a file outside the target: {name!r}")
    if any(part in ("..", "") for part in parts):
        raise SandboxBootError(f"the bundle holds a file outside the target: {name!r}")
    path = root.joinpath(*parts)
    if not path.resolve().is_relative_to(root.resolve()):
        raise SandboxBootError(f"the bundle holds a file outside the target: {name!r}")
    return path


def env_file(canaries: CanarySet) -> str:
    """The environment file that carries the canary values.

    The Docker CLI reads it on the host, and the launcher reads it inside a
    Daytona sandbox, so the values never reach a process list. The values are
    hexadecimal, so no line of the file can hold a second line.
    """
    lines = [f"{name}={value}" for name, value in sorted(canary_env(canaries).items())]
    return "\n".join(lines) + "\n"


def first_line(text: bytes) -> str:
    """The first line of what the Docker CLI or the probe printed."""
    return first_line_of(text.decode("utf-8", errors="replace"))


def first_line_of(text: str) -> str:
    """The first line of a text, without the rest of it."""
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:MESSAGE_LIMIT]
    return ""


def boot_message(text: str) -> str:
    """The message of the boot script, or the last line it printed.

    The boot script prints one JSON line with the type of the exception of the
    target and a short message. Anything else is a line of a log of the
    target.
    """
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            document = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(document, dict) and "error" in document:
            message = str(document.get("message") or document["error"])
            return message[:MESSAGE_LIMIT]
    return first_line_of(text) or "the target did not start"


def probe_message(text: str, err: bytes) -> str:
    """The message of a probe that failed."""
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            document = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(document, dict) and "error" in document:
            error = document["error"]
            if isinstance(error, dict):
                return str(error.get("message") or error.get("type") or "the probe failed")
            return str(error)
    return first_line(err) or "the probe of the sandbox failed"
