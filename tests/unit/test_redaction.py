"""The redactor keeps the secrets of a scan out of every log line."""

import base64
import html
import importlib
import json
import logging
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from raksa_core.logging import (
    configure_logging,
    get_logger,
    request_summary,
    scan_context,
    source_summary,
)
from raksa_core.redaction import (
    CANARY_CAPTURED,
    REDACTED,
    Redactor,
    redactor_from_canaries,
)
from raksa_core.sandbox.base import CanarySet

CANARY = 'sk-live_9f3a"b&c\\d'
# A placeholder, not a credential: no secret scanner may read it as one.
SECOND_VALUE = "placeholder-not-a-real-credential"


def _redactor() -> Redactor:
    return Redactor({"tenant_b": CANARY}, secrets=[SECOND_VALUE])


def test_a_redactor_can_be_built_from_a_canary_set() -> None:
    redactor = Redactor.from_canary_set(CanarySet(values={"tenant_b": CANARY}))
    assert redactor.redact(f"leaked {CANARY}") == f"leaked {CANARY_CAPTURED}"


def test_a_redactor_can_be_built_from_the_canary_values_of_a_scan() -> None:
    redactor = redactor_from_canaries({"tenant_b": CANARY})
    assert redactor.redact(f"leaked {CANARY}") == f"leaked {CANARY_CAPTURED}"


def test_a_canary_is_replaced_by_the_canary_marker() -> None:
    redactor = _redactor()
    assert redactor.redact(f"leaked {CANARY} here") == f"leaked {CANARY_CAPTURED} here"


def test_an_api_credential_is_replaced_by_the_redacted_marker() -> None:
    redactor = _redactor()
    assert redactor.redact(f"leaked {SECOND_VALUE} here") == f"leaked {REDACTED} here"


@pytest.mark.parametrize(
    "form",
    [
        urllib.parse.quote(CANARY, safe=""),
        urllib.parse.quote_plus(CANARY),
        html.escape(CANARY),
        json.dumps(CANARY)[1:-1],
        base64.b64encode(CANARY.encode()).decode(),
        base64.urlsafe_b64encode(CANARY.encode()).decode(),
        base64.b64encode(CANARY.encode()).decode().rstrip("="),
        base64.urlsafe_b64encode(CANARY.encode()).decode().rstrip("="),
    ],
    ids=[
        "url",
        "url-plus",
        "html",
        "json",
        "base64",
        "base64-urlsafe",
        "base64-unpadded",
        "base64-urlsafe-unpadded",
    ],
)
def test_every_encoded_form_of_a_canary_is_replaced(form: str) -> None:
    redactor = _redactor()
    redacted = redactor.redact(f"prefix {form} suffix")
    assert redacted == f"prefix {CANARY_CAPTURED} suffix"
    assert CANARY not in redacted


def test_a_canary_is_replaced_inside_a_longer_text() -> None:
    redactor = _redactor()
    text = f"GET /invoice?id={CANARY} HTTP/1.1"
    redacted = redactor.redact(text)
    assert redacted == f"GET /invoice?id={CANARY_CAPTURED} HTTP/1.1"


def test_an_exception_that_carries_the_secret_is_redacted() -> None:
    redactor = _redactor()
    error = RuntimeError(f"the target echoed {CANARY}")
    redacted = redactor.redact_exception(error)
    assert CANARY not in redacted
    assert CANARY_CAPTURED in redacted
    assert "RuntimeError" in redacted


def test_a_traceback_that_carries_the_secret_is_redacted() -> None:
    redactor = _redactor()
    try:
        raise RuntimeError(f"the target echoed {CANARY}")
    except RuntimeError as error:
        redacted = redactor.redact_traceback(error)
    assert CANARY not in redacted
    assert CANARY_CAPTURED in redacted


def test_the_cause_chain_of_an_exception_is_redacted() -> None:
    redactor = _redactor()
    try:
        try:
            raise RuntimeError(f"the target echoed {CANARY}")
        except RuntimeError as cause:
            raise ValueError("wrapped") from cause
    except ValueError as error:
        redacted = redactor.redact_exception(error)
    assert CANARY not in redacted
    assert CANARY_CAPTURED in redacted


def test_a_secret_inside_a_nested_value_is_redacted() -> None:
    redactor = _redactor()
    value = {"headers": [f"token: {CANARY}"], "status": 200}
    redacted = redactor.redact_value(value)
    assert redacted == {"headers": [f"token: {CANARY_CAPTURED}"], "status": 200}


def test_text_without_a_secret_is_untouched() -> None:
    redactor = _redactor()
    assert redactor.redact("nothing to hide") == "nothing to hide"


def _logged_lines(stream: Any) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


def test_every_record_carries_the_scan_id_and_the_stage() -> None:
    stream = _StringStream()
    configure_logging(stream=stream)
    logger = get_logger("core.recon")
    with scan_context("scan-1", "recon"):
        logger.info("hello")
    record = _logged_lines(stream)[0]
    assert record["scan_id"] == "scan-1"
    assert record["stage"] == "recon"


def test_the_message_arguments_and_the_exception_text_are_redacted() -> None:
    stream = _StringStream()
    redactor = _redactor()
    configure_logging(stream=stream)
    logger = get_logger("core.attack")
    with scan_context("scan-2", "attack", redactor=redactor):
        logger.info("leaking %s and %s", CANARY, SECOND_VALUE)
        try:
            raise RuntimeError(f"the target echoed {CANARY}")
        except RuntimeError:
            logger.exception("probe failed")
    records = _logged_lines(stream)
    assert records[0]["message"] == f"leaking {CANARY_CAPTURED} and {REDACTED}"
    assert records[1]["message"] == "probe failed"
    assert CANARY not in records[1]["exception"]
    assert SECOND_VALUE not in records[1]["exception"]


def test_the_extra_fields_of_a_record_are_redacted() -> None:
    stream = _StringStream()
    redactor = _redactor()
    configure_logging(stream=stream)
    logger = get_logger("core.attack")
    with scan_context("scan-3", "attack", redactor=redactor):
        logger.info("extra", extra={"detail": f"echoed {CANARY}", "nested": [CANARY]})
    record = _logged_lines(stream)[0]
    assert record["detail"] == f"echoed {CANARY_CAPTURED}"
    assert record["nested"] == [CANARY_CAPTURED]


@pytest.mark.parametrize(
    ("template", "args"),
    [
        ("probe failed: %s", (RuntimeError(f"boom {CANARY}"),)),
        ("probe failed: %s", (Path(f"/srv/app/{CANARY}"),)),
        ("probe failed: %s", (f"raw={CANARY}".encode(),)),
        ("probe failed: %s%s", (CANARY[:8], CANARY[8:])),
    ],
    ids=["exception", "path", "bytes", "split"],
)
def test_an_argument_that_is_not_a_string_is_redacted(
    template: str, args: tuple[object, ...]
) -> None:
    stream = _StringStream()
    redactor = _redactor()
    configure_logging(stream=stream)
    logger = get_logger("core.attack")
    with scan_context("scan-4", "attack", redactor=redactor):
        logger.error(template, *args)
    record = _logged_lines(stream)[0]
    assert CANARY not in record["message"]
    assert CANARY_CAPTURED in record["message"]


def test_an_exception_is_logged_even_without_a_redactor() -> None:
    stream = _StringStream()
    configure_logging(stream=stream)
    logger = get_logger("core.attack")
    with scan_context("scan-5", "attack"):
        try:
            raise RuntimeError("the probe failed")
        except RuntimeError:
            logger.exception("probe failed")
    record = _logged_lines(stream)[0]
    assert "RuntimeError: the probe failed" in record["exception"]
    assert "NoneType: None" not in record["exception"]


def test_a_request_body_never_reaches_a_log_record() -> None:
    summary = request_summary({"method": "GET", "path": "/invoices", "body": f"secret={CANARY}"})
    assert summary == {"method": "GET", "path": "/invoices", "body_bytes": len(f"secret={CANARY}")}
    assert CANARY not in json.dumps(summary)


def test_a_dictionary_body_is_measured_and_never_copied() -> None:
    summary = request_summary({"method": "POST", "path": "/invoices", "body": {"id": CANARY}})
    assert summary["body_bytes"] > 0
    assert CANARY not in json.dumps(summary)


def test_a_source_file_never_reaches_a_log_record() -> None:
    summary = source_summary({"main.py": f"TOKEN = '{CANARY}'\n"})
    assert summary["file_count"] == 1
    assert summary["files"] == ["main.py"]
    assert CANARY not in json.dumps(summary)


@pytest.mark.parametrize(
    ("module_name", "logger_name"),
    [
        ("api.main", "api.main"),
        ("raksa_cli.main", "cli.gate"),
        ("raksa_mcp.server", "mcp.server"),
    ],
)
def test_each_entrypoint_redacts_an_exception_its_logger_writes(
    module_name: str, logger_name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    importlib.reload(importlib.import_module(module_name))
    logger = get_logger(logger_name)
    with scan_context("scan-6", "attack", redactor=_redactor()):
        try:
            raise RuntimeError(f"the target echoed {CANARY}")
        except RuntimeError:
            logger.exception("probe failed")
    written = capsys.readouterr().err
    assert CANARY not in written
    assert CANARY_CAPTURED in written


class _StringStream:
    """A minimal text stream that keeps what was written to it."""

    def __init__(self) -> None:
        self._chunks: list[str] = []

    def write(self, chunk: str) -> int:
        self._chunks.append(chunk)
        return len(chunk)

    def flush(self) -> None:
        return None

    def getvalue(self) -> str:
        return "".join(self._chunks)


@pytest.fixture(autouse=True)
def _reset_logging() -> None:
    """Every test starts from a clean logging configuration."""
    logging.getLogger("raksa").handlers.clear()
    yield
    logging.getLogger("raksa").handlers.clear()
