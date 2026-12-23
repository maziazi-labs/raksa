"""Structured logging for every raksa component.

There is one logging configuration and one record shape. Every record carries
the `scan_id` and the `stage` it belongs to, and every record passes through
the `Redactor` of the running scan before it is written.

A record never carries a full request body, a full response body or the source
of the scanned application. The `request_summary`, `response_summary` and
`source_summary` helpers report what happened without copying the content.
"""

from __future__ import annotations

import contextvars
import json
import logging
import sys
import traceback
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any, Final, TextIO

from raksa_core.redaction import Redactor

SCAN_ID_FIELD: Final = "scan_id"
STAGE_FIELD: Final = "stage"

# The longest excerpt of a value that a log record may carry.
MAX_VALUE_CHARS: Final = 200

UNKNOWN: Final = "-"

_STANDARD_RECORD_ATTRS: Final = frozenset(
    vars(logging.LogRecord("raksa", logging.INFO, "", 0, "", (), None))
)

_scan_id: contextvars.ContextVar[str] = contextvars.ContextVar("raksa_scan_id", default=UNKNOWN)
_stage: contextvars.ContextVar[str] = contextvars.ContextVar("raksa_stage", default=UNKNOWN)
_redactor: contextvars.ContextVar[Redactor | None] = contextvars.ContextVar(
    "raksa_redactor", default=None
)


def get_logger(name: str) -> logging.Logger:
    """The logger of a component. Every logger lives under the `raksa` namespace."""
    if name == "raksa" or name.startswith("raksa."):
        return logging.getLogger(name)
    return logging.getLogger(f"raksa.{name}")


@contextmanager
def scan_context(
    scan_id: str,
    stage: str,
    *,
    redactor: Redactor | None = None,
) -> Iterator[None]:
    """Bind the scan id, the stage and the redactor of the running scan.

    Every record written inside the block carries the bound values, and every
    secret of the redactor is removed from it.
    """
    scan_token = _scan_id.set(scan_id)
    stage_token = _stage.set(stage)
    redactor_token = _redactor.set(redactor) if redactor is not None else None
    try:
        yield
    finally:
        _scan_id.reset(scan_token)
        _stage.reset(stage_token)
        if redactor_token is not None:
            _redactor.reset(redactor_token)


@contextmanager
def stage_context(stage: str) -> Iterator[None]:
    """Bind the stage of the current scan for the duration of the block."""
    token = _stage.set(stage)
    try:
        yield
    finally:
        _stage.reset(token)


def install_redactor(redactor: Redactor | None) -> None:
    """Install the redactor of the running scan for the current context."""
    _redactor.set(redactor)


def redact_extra(value: Any, redactor: Redactor) -> Any:
    """Redact the value of an extra field, keeping a JSON type where it has one.

    An object that has no JSON form is redacted through its text form, because
    the record would be serialized with `str()` anyway.
    """
    if isinstance(value, str):
        return redactor.redact(value)
    if isinstance(value, Mapping):
        return {
            redactor.redact(str(key)): redact_extra(item, redactor) for key, item in value.items()
        }
    if isinstance(value, tuple):
        return tuple(redact_extra(item, redactor) for item in value)
    if isinstance(value, list):
        return [redact_extra(item, redactor) for item in value]
    if isinstance(value, bool | int | float) or value is None:
        return value
    return redactor.redact(str(value))


class ScanContextFilter(logging.Filter):
    """Attach the scan id and the stage to a record and remove its secrets.

    The message is redacted after it is formatted, so an argument that is not
    a string, and a secret that is split over two arguments, cannot leak.
    """

    def __init__(self, redactor: Redactor | None = None) -> None:
        super().__init__()
        self._fallback_redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        setattr(record, SCAN_ID_FIELD, getattr(record, SCAN_ID_FIELD, None) or _scan_id.get())
        setattr(record, STAGE_FIELD, getattr(record, STAGE_FIELD, None) or _stage.get())
        redactor = _redactor.get() or self._fallback_redactor
        if redactor is not None:
            self._redact(record, redactor)
        return True

    @staticmethod
    def _redact(record: logging.LogRecord, redactor: Redactor) -> None:
        """Remove every secret of the running scan from one record."""
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            message = str(record.msg)
        record.msg = redactor.redact(message)
        record.args = None
        for key, value in list(record.__dict__.items()):
            if key in _STANDARD_RECORD_ATTRS or key.startswith("_"):
                continue
            record.__dict__[key] = redact_extra(value, redactor)
        if record.exc_info and record.exc_info[0] is not None:
            record.exc_text = redactor.redact("".join(traceback.format_exception(*record.exc_info)))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redactor.redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redactor.redact(record.stack_info)


class JsonFormatter(logging.Formatter):
    """Write one JSON object per record, with the scan id and the stage."""

    def format(self, record: logging.LogRecord) -> str:
        if record.exc_info and record.exc_info[0] is not None and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        payload: dict[str, Any] = {
            "timestamp": self.formatTime(record),
            "level": record.levelname,
            "logger": record.name,
            SCAN_ID_FIELD: getattr(record, SCAN_ID_FIELD, UNKNOWN),
            STAGE_FIELD: getattr(record, STAGE_FIELD, UNKNOWN),
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD_RECORD_ATTRS and key != "exc_text" and not key.startswith("_"):
                payload[key] = value
        if record.exc_text:
            payload["exception"] = record.exc_text
        if record.stack_info:
            payload["stack_info"] = record.stack_info
        return json.dumps(payload, default=str)


def configure_logging(
    *,
    level: int = logging.INFO,
    stream: TextIO | None = None,
    redactor: Redactor | None = None,
) -> logging.Logger:
    """Configure the one logging pipeline that every raksa component writes to.

    Calling it again replaces the previous configuration instead of adding a
    second handler.
    """
    logger = logging.getLogger("raksa")
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(ScanContextFilter(redactor))
    logger.addHandler(handler)
    return logger


def preview(value: str, limit: int = MAX_VALUE_CHARS) -> str:
    """A short excerpt of a value. The rest is dropped, never logged."""
    if len(value) <= limit:
        return value
    return f"{value[:limit]}...[truncated]"


def body_size(body: Any) -> int:
    """The size of a body in bytes. The body itself is never returned."""
    if body is None:
        return 0
    if isinstance(body, bytes):
        return len(body)
    if isinstance(body, str):
        return len(body.encode("utf-8"))
    try:
        return len(json.dumps(body, default=str).encode("utf-8"))
    except (TypeError, ValueError):
        return 0


def request_summary(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Loggable metadata of a request. The body is measured, never copied."""
    return {
        "method": spec.get("method"),
        "path": spec.get("path"),
        "body_bytes": body_size(spec.get("body")),
    }


def response_summary(status: int, body: str | bytes | None = None) -> dict[str, Any]:
    """Loggable metadata of a response. The body is measured, never copied."""
    return {
        "status": status,
        "body_bytes": body_size(body),
    }


def source_summary(files: Mapping[str, str]) -> dict[str, Any]:
    """Loggable metadata of a source bundle. The file contents are never copied."""
    return {
        "file_count": len(files),
        "total_lines": sum(text.count("\n") + 1 for text in files.values()),
        "files": sorted(files),
    }
