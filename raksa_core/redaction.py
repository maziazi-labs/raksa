"""Secret redaction shared by the logger, the transcript and the reports.

A scan holds a handful of secret values: the canaries planted in the sandbox
and the credentials the pipeline itself uses. None of them may reach a log
line, a transcript, an exception message or a report. The `Redactor` holds the
values of the current scan and replaces every form they can travel in with a
fixed marker.

The two markers are part of the contract with the transcript, the ledger and
the reports: they are exactly `[CANARY_CAPTURED]` and `[REDACTED]`.
"""

from __future__ import annotations

import base64
import html
import json
import traceback
import urllib.parse
from collections.abc import Iterable, Mapping
from typing import Any, Final, Protocol

from raksa_core.schemas import CanaryType

CANARY_CAPTURED: Final = "[CANARY_CAPTURED]"
REDACTED: Final = "[REDACTED]"

# A short value has too many encoded forms that collide with ordinary text.
# Below this length only the value itself is replaced.
MIN_ENCODED_LENGTH: Final = 4


class HasSecretValues(Protocol):
    """Anything that holds secret values, such as a canary set.

    Only the values are read, so the keys may be of any type.
    """

    @property
    def values(self) -> Mapping[Any, str]: ...


def encoded_forms(value: str) -> list[str]:
    """Every form in which `value` can appear in a log line or a transcript.

    The list starts with the value itself and is deduplicated, so a caller can
    rely on the first entry being the plain value.
    """
    forms: list[str] = [value]
    if len(value) >= MIN_ENCODED_LENGTH:
        forms.append(urllib.parse.quote(value, safe=""))
        forms.append(urllib.parse.quote_plus(value))
        forms.append(html.escape(value))
        forms.append(json.dumps(value)[1:-1])
        # The text form of a value that is shown by repr(), such as a byte string.
        forms.append(repr(value)[1:-1])
        encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
        url_encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii")
        forms.append(encoded)
        forms.append(url_encoded)
        forms.append(encoded.rstrip("="))
        forms.append(url_encoded.rstrip("="))
    unique: list[str] = []
    for form in forms:
        if form and form not in unique:
            unique.append(form)
    return unique


class Redactor:
    """Holds the secret values of one scan and removes them from any text.

    Canary values are replaced with `[CANARY_CAPTURED]`, every other secret
    with `[REDACTED]`. The replacement covers the plain value and its URL,
    HTML, JSON and base64 encodings.
    """

    def __init__(
        self,
        canaries: Mapping[Any, str] | None = None,
        *,
        secrets: Iterable[str] = (),
    ) -> None:
        self._markers: dict[str, str] = {}
        for value in (canaries or {}).values():
            self.add_canary(value)
        for value in secrets:
            self.add_secret(value)

    @classmethod
    def from_canary_set(cls, canaries: HasSecretValues) -> Redactor:
        """Build a redactor from a canary set."""
        return cls(canaries.values)

    def add_canary(self, value: str) -> None:
        """Register a canary value. It is replaced with `[CANARY_CAPTURED]`."""
        self._register(value, CANARY_CAPTURED)

    def add_secret(self, value: str) -> None:
        """Register a secret value. It is replaced with `[REDACTED]`."""
        self._register(value, REDACTED)

    def _register(self, value: str, marker: str) -> None:
        if not value:
            return
        for form in encoded_forms(value):
            self._markers.setdefault(form, marker)

    def __repr__(self) -> str:
        """The number of known values, never the values themselves."""
        return f"Redactor(values={len(self._markers)})"

    @property
    def _pairs(self) -> list[tuple[str, str]]:
        """The needles to replace, longest first so a short form cannot win."""
        return sorted(self._markers.items(), key=lambda item: len(item[0]), reverse=True)

    def redact(self, text: str) -> str:
        """Replace every known secret form in `text` with its marker."""
        if not text:
            return text
        for needle, marker in self._pairs:
            if needle in text:
                text = text.replace(needle, marker)
        return text

    def redact_value(self, value: Any) -> Any:
        """Redact the strings inside a JSON-like value, keeping its shape.

        An object that is neither a string nor a container is redacted through
        its text form, so an exception or a byte string cannot leak either.
        """
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, Mapping):
            return {self.redact(str(key)): self.redact_value(item) for key, item in value.items()}
        if isinstance(value, tuple):
            return tuple(self.redact_value(item) for item in value)
        if isinstance(value, list):
            return [self.redact_value(item) for item in value]
        if isinstance(value, BaseException):
            return self.redact(str(value))
        if isinstance(value, bytes):
            return self.redact(value.decode("utf-8", errors="replace"))
        return value

    def redact_args(self, args: tuple[Any, ...] | Mapping[str, Any] | None) -> Any:
        """Redact the arguments of a log call."""
        if args is None:
            return None
        return self.redact_value(args)

    def redact_exception(self, error: BaseException) -> str:
        """The text of an exception and of its causes, without any secret."""
        parts: list[str] = []
        seen: set[int] = set()
        current: BaseException | None = error
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            parts.append(self.redact(f"{type(current).__name__}: {current}"))
            current = current.__cause__ or current.__context__
        return "\n".join(parts)

    def redact_traceback(self, error: BaseException) -> str:
        """The formatted traceback of an exception, without any secret."""
        formatted = "".join(traceback.format_exception(type(error), error, error.__traceback__))
        return self.redact(formatted)


def redactor_from_canaries(values: Mapping[CanaryType, str]) -> Redactor:
    """Build a redactor from the canary values of a scan."""
    return Redactor(values)
