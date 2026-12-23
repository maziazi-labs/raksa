"""The canary values of one sandbox.

A canary is a secret that Raksa plants in the sandbox where the target runs.
If the target leaks it in a response, Raksa has proof of an exploit. The
planted values are the only proof there is, so they are generated per sandbox
and never reused.

The rules, decided in issue #3 and recorded in ``docs/public/verification.md``:

* **An opaque format.** A value is ``secrets.token_hex(16)``: exactly 32
  lowercase hexadecimal characters from the operating system CSPRNG. It has no
  constant part, no prefix and no suffix, so a patch that filters on the
  literal value has nothing to match.
* **No derivation.** A value is not derived from the name of the canary, the
  fixture, the scan id or the sandbox id, so two sandboxes of one scan share
  no value.
* **Public names.** Only the values are secret. The names are fixed, because
  the fixture code has to read them: ``RAKSA_CANARY_TENANT_B`` and
  ``RAKSA_CANARY_SQLITE_SECRET`` are environment variables,
  ``/etc/raksa_canary.txt`` is a read-only file, and ``in_memory_marker``
  stays in memory.
* **Registered at once.** Every value is registered with the redactor the
  moment it exists, so it cannot reach a log line, a prompt, a transcript or
  a report.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Final

from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import CanarySet
from raksa_core.schemas import CanaryType

CANARY_VALUE_BYTES: Final = 16
"""The number of random bytes behind one canary value."""

CANARY_VALUE_LENGTH: Final = 32
"""The number of characters in one canary value."""

CANARY_TYPES: Final[tuple[CanaryType, ...]] = (
    "tenant_b",
    "sqlite_secret",
    "file_canary",
    "in_memory_marker",
)
"""The canary types of one sandbox, in the order they are generated."""

CANARY_ENV_VARS: Final[tuple[tuple[str, CanaryType], ...]] = (
    ("RAKSA_CANARY_TENANT_B", "tenant_b"),
    ("RAKSA_CANARY_SQLITE_SECRET", "sqlite_secret"),
)
"""The environment variables the target reads a canary from, as (name, type) pairs."""

CANARY_FILE_PATH: Final = "/etc/raksa_canary.txt"
"""The read-only file the target reads a canary from."""

CANARY_FILE_MODE: Final = 0o444
"""The mode of the canary file: readable by everyone, writable by nobody."""

CANARY_FILE_TYPE: Final[CanaryType] = "file_canary"
"""The type of the value in ``CANARY_FILE_PATH``."""


@dataclass(frozen=True, slots=True)
class CanaryFile:
    """The read-only file the sandbox runner plants for the target.

    The content is a canary value, so it stays out of the repr: it must never
    reach a log line, a prompt or a report.
    """

    path: str
    content: str = field(repr=False)
    mode: int = CANARY_FILE_MODE


def generate_canary_value() -> str:
    """Return one canary value.

    The value is 32 lowercase hexadecimal characters drawn from the operating
    system CSPRNG. It carries no constant part, so a patch that filters on a
    literal value, a prefix or a name has nothing to match, and it is not
    derived from anything a patch author can see.
    """
    return secrets.token_hex(CANARY_VALUE_BYTES)


def generate_canaries(redactor: Redactor) -> CanarySet:
    """Create the canary set of one sandbox.

    Every value is registered with `redactor` the moment it exists, before the
    next one is generated, so no value can reach a log line, a prompt or a
    report before the redactor knows it. Two sandboxes of one scan get
    unrelated values: nothing here is derived from the scan, the sandbox or
    the name of the canary.
    """
    values: dict[CanaryType, str] = {}
    for canary_type in CANARY_TYPES:
        value = generate_canary_value()
        while value in values.values():
            value = generate_canary_value()
        values[canary_type] = value
        redactor.add_canary(value)
    return CanarySet(values=values)


def canary_env(canaries: CanarySet) -> dict[str, str]:
    """The environment variables that carry the canary values into the sandbox.

    A set that does not carry a value for every environment variable is
    rejected: a target with a missing variable has no secret to leak, and the
    scan would report a pass it never proved.
    """
    return {name: _value(canaries, canary_type) for name, canary_type in CANARY_ENV_VARS}


def canary_file(canaries: CanarySet) -> CanaryFile:
    """The read-only file the sandbox runner writes for the target.

    The file is written by the runner and left read-only: readable by
    everyone, writable by nobody. A set that carries no file canary is
    rejected, for the same reason ``canary_env`` rejects a set with a missing
    variable.
    """
    return CanaryFile(
        path=CANARY_FILE_PATH,
        content=_value(canaries, CANARY_FILE_TYPE),
        mode=CANARY_FILE_MODE,
    )


def _value(canaries: CanarySet, canary_type: CanaryType) -> str:
    """The value of one type, or a clear error when the set does not carry it."""
    try:
        return canaries.values[canary_type]
    except KeyError:
        raise KeyError(f"the canary set carries no value for {canary_type!r}") from None
