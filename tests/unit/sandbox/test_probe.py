"""Tests for the probe that sends requests from inside the sandbox.

The target of the probe is the application next to it, on 127.0.0.1. The
tests stand a throwaway application in its place.
"""

import contextlib
import inspect
import io
import json
import socket
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from raksa_core.sandbox import _raksa_probe as probe
from raksa_core.sandbox.base import ProbeResult


@dataclass
class _Reply:
    """What the throwaway application answers."""

    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    delay: float = 0.0
    raw: bytes | None = None


@dataclass
class _Request:
    """One request the throwaway application received."""

    method: str
    path: str
    headers: dict[str, str]
    body: bytes


class _Server(ThreadingHTTPServer):
    """The server of the throwaway application."""

    target: "_Target"

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Stay quiet when the probe hangs up while the answer is on its way."""
        error = sys.exc_info()[1]
        if isinstance(error, ConnectionResetError):
            return
        super().handle_error(request, client_address)


class _Target:
    """A throwaway application, standing in for the one inside the sandbox."""

    def __init__(self) -> None:
        self.requests: list[_Request] = []
        self.reply = _Reply()
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.target = self
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class _Handler(BaseHTTPRequestHandler):
    """The one route of the throwaway application."""

    protocol_version = "HTTP/1.1"

    def _serve(self) -> None:
        target: _Target = self.server.target
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        target.requests.append(_Request(self.command, self.path, dict(self.headers), body))
        reply = target.reply
        if reply.delay:
            time.sleep(reply.delay)
        if reply.raw is not None:
            # The answer goes out byte for byte, so it can end in the middle.
            self.close_connection = True
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(reply.raw)
            return
        self.send_response(reply.status)
        for name, value in reply.headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(reply.body)))
        self.end_headers()
        if self.command == "HEAD":
            return
        # The probe stops reading at the cap and closes the connection.
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.wfile.write(reply.body)

    do_GET = _serve
    do_HEAD = _serve
    do_POST = _serve
    do_PUT = _serve
    do_PATCH = _serve
    do_DELETE = _serve

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the test output clean."""


@pytest.fixture
def target() -> Iterator[_Target]:
    application = _Target()
    try:
        yield application
    finally:
        application.stop()


@pytest.fixture
def target_url(target: _Target, monkeypatch: pytest.MonkeyPatch) -> str:
    """Point the probe at the throwaway application."""
    monkeypatch.setattr(probe, "TARGET_URL", target.url)
    return target.url


def _spec(**overrides: Any) -> dict[str, Any]:
    spec: dict[str, Any] = {"method": "GET", "path": "/invoices/2"}
    spec.update(overrides)
    return spec


def _send(**overrides: Any) -> dict[str, Any]:
    """Send one request and return its result."""
    spec = probe.parse_specs(json.dumps([_spec(**overrides)]))[0]
    return probe.send_request(spec)


def _trickle_server(prefix: bytes, trickle: bytes, delay: float) -> str:
    """A server that answers one byte at a time.

    The prefix goes out at once, the rest byte by byte, with a pause between
    the bytes: a target that answers in pieces.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    host, port = listener.getsockname()

    def serve() -> None:
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        try:
            connection.sendall(prefix)
            for byte in trickle:
                connection.sendall(bytes([byte]))
                time.sleep(delay)
        except OSError:
            pass
        finally:
            connection.close()
            listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return f"http://{host}:{port}"


# --- The exchange ------------------------------------------------------------


def test_a_request_reaches_the_target(target: _Target, target_url: str) -> None:
    target.reply = _Reply(
        status=200,
        headers=[("Content-Type", "application/json")],
        body=b'{"id": 2}',
    )
    result = _send()
    assert result["status"] == 200
    assert result["headers"]["content-type"] == "application/json"
    assert result["body"] == '{"id": 2}'
    assert target.requests[0].method == "GET"
    assert target.requests[0].path == "/invoices/2"


def test_the_result_is_a_probe_result(target_url: str) -> None:
    result = _send()
    parsed = ProbeResult.model_validate(result)
    assert parsed.request.path == "/invoices/2"
    assert parsed.request.method == "GET"
    assert parsed.status == 200


def test_the_query_of_the_spec_is_sent(target: _Target, target_url: str) -> None:
    _send(query={"q": "raksa", "page": "2"})
    assert target.requests[0].path == "/invoices/2?q=raksa&page=2"


def test_a_json_body_is_sent(target: _Target, target_url: str) -> None:
    _send(method="POST", body={"name": "raksa"})
    request = target.requests[0]
    assert request.headers["Content-Type"] == "application/json"
    assert json.loads(request.body) == {"name": "raksa"}


def test_a_path_with_a_space_reaches_the_target_encoded(target: _Target, target_url: str) -> None:
    _send(path="/invoices?q=1 OR 1=1")
    assert target.requests[0].path == "/invoices?q=1%20OR%201=1"


# --- The deadline ------------------------------------------------------------


def test_the_request_timeout_is_five_seconds() -> None:
    assert probe.REQUEST_TIMEOUT_SECONDS == 5.0
    timeout = inspect.signature(probe.send_request).parameters["timeout"]
    assert timeout.default == 5.0


def test_a_hanging_endpoint_times_out(target: _Target, target_url: str) -> None:
    target.reply = _Reply(delay=30.0)
    spec = probe.parse_specs(json.dumps([_spec()]))[0]
    started = time.monotonic()
    result = probe.send_request(spec, timeout=0.5)
    elapsed = time.monotonic() - started
    assert result["status"] == 0
    assert result["headers"][probe.ERROR_HEADER] == "timeout"
    assert elapsed < 5.0


def test_a_target_that_does_not_answer_leaves_no_status(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "TARGET_URL", "http://127.0.0.1:1")
    result = _send()
    assert result["status"] == 0
    assert result["headers"][probe.ERROR_HEADER] == "connection refused"
    assert result["body"] == ""


def test_a_target_that_answers_the_body_byte_by_byte_times_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = _trickle_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n",
        b"x" * 30,
        0.2,
    )
    monkeypatch.setattr(probe, "TARGET_URL", url)
    spec = probe.parse_specs(json.dumps([_spec()]))[0]
    started = time.monotonic()
    result = probe.send_request(spec, timeout=1.0)
    elapsed = time.monotonic() - started
    assert result["status"] == 0
    assert result["headers"][probe.ERROR_HEADER] == "timeout"
    assert elapsed < 3.0


def test_a_target_that_answers_the_headers_byte_by_byte_times_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = _trickle_server(b"", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0.2)
    monkeypatch.setattr(probe, "TARGET_URL", url)
    spec = probe.parse_specs(json.dumps([_spec()]))[0]
    started = time.monotonic()
    result = probe.send_request(spec, timeout=1.0)
    elapsed = time.monotonic() - started
    assert result["status"] == 0
    assert result["headers"][probe.ERROR_HEADER] == "timeout"
    assert elapsed < 3.0


# --- The body ----------------------------------------------------------------


def test_a_ten_megabyte_body_is_capped(target: _Target, target_url: str) -> None:
    target.reply = _Reply(body=b"x" * (10 * 1024 * 1024))
    result = _send()
    assert len(result["body"].encode("utf-8")) <= probe.MAX_BODY_BYTES
    assert result["headers"][probe.TRUNCATED_HEADER] == "true"


def test_a_body_at_the_cap_is_not_marked_as_truncated(target: _Target, target_url: str) -> None:
    target.reply = _Reply(body=b"x" * probe.MAX_BODY_BYTES)
    result = _send()
    assert len(result["body"].encode("utf-8")) == probe.MAX_BODY_BYTES
    assert probe.TRUNCATED_HEADER not in result["headers"]


def test_binary_content_does_not_break_the_output(target: _Target, target_url: str) -> None:
    target.reply = _Reply(body=b"\x00\x01\xfe\xff")
    result = _send()
    assert result["body"] == "\x00\x01\ufffd\ufffd"
    assert json.loads(json.dumps(result)) == result
    ProbeResult.model_validate(result)


def test_an_answer_that_ends_in_the_middle_keeps_what_arrived(
    target: _Target,
    target_url: str,
) -> None:
    target.reply = _Reply(
        raw=b"HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n14\r\nhello"
    )
    result = _send()
    assert result["status"] == 500
    assert result["body"] == "hello"
    assert result["headers"][probe.TRUNCATED_HEADER] == "true"


# --- The headers -------------------------------------------------------------


def test_repeated_response_headers_are_kept(target: _Target, target_url: str) -> None:
    target.reply = _Reply(
        headers=[
            ("X-Tag", "first"),
            ("X-Tag", "second"),
            ("Set-Cookie", "session=1"),
            ("Set-Cookie", "theme=dark"),
        ]
    )
    headers = _send()["headers"]
    assert headers["x-tag"] == "first, second"
    assert headers["set-cookie"] == "session=1\ntheme=dark"


def test_the_target_cannot_spoof_a_marker_of_raksa(target: _Target, target_url: str) -> None:
    target.reply = _Reply(headers=[("X-Raksa-Body-Truncated", "true")])
    assert probe.TRUNCATED_HEADER not in _send()["headers"]


def test_a_redirect_is_not_followed(target: _Target, target_url: str) -> None:
    target.reply = _Reply(status=302, headers=[("Location", "/elsewhere")])
    result = _send()
    assert result["status"] == 302
    assert len(target.requests) == 1


# --- The path ----------------------------------------------------------------


def test_a_path_that_names_another_host_is_refused(target: _Target, target_url: str) -> None:
    with pytest.raises(probe.InvalidRequestSpec):
        probe.parse_specs(json.dumps([_spec(path="http://evil.example/")]))
    assert target.requests == []


def test_a_protocol_relative_path_is_refused(target: _Target, target_url: str) -> None:
    with pytest.raises(probe.InvalidRequestSpec):
        probe.parse_specs(json.dumps([_spec(path="//evil.example/invoices")]))
    assert target.requests == []


def test_a_path_that_is_not_absolute_is_refused(target: _Target, target_url: str) -> None:
    with pytest.raises(probe.InvalidRequestSpec):
        probe.parse_specs(json.dumps([_spec(path="invoices/2")]))
    assert target.requests == []


def test_a_header_that_carries_a_line_break_is_refused(target: _Target, target_url: str) -> None:
    with pytest.raises(probe.InvalidRequestSpec):
        probe.parse_specs(json.dumps([_spec(headers={"X-Token": "a\r\nX-Other: b"})]))
    assert target.requests == []


def test_a_header_that_carries_a_character_that_is_not_a_byte_is_refused(
    target: _Target,
    target_url: str,
) -> None:
    with pytest.raises(probe.InvalidRequestSpec):
        probe.parse_specs(json.dumps([_spec(headers={"X-Token": "€"})]))
    assert target.requests == []


def test_a_header_name_that_is_not_a_token_is_refused(target: _Target, target_url: str) -> None:
    with pytest.raises(probe.InvalidRequestSpec):
        probe.parse_specs(json.dumps([_spec(headers={"X Token": "a"})]))
    assert target.requests == []


# --- The protocol ------------------------------------------------------------


def test_the_probe_writes_the_results_as_json(
    target: _Target,
    target_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps([_spec()])))
    assert probe.main() == 0
    results = json.loads(capsys.readouterr().out)
    assert len(results) == 1
    assert ProbeResult.model_validate(results[0]).status == 200


def test_the_probe_sends_nothing_when_one_spec_is_invalid(
    target: _Target,
    target_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    specs = [_spec(), _spec(path="http://evil.example/")]
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(specs)))
    assert probe.main() == 1
    assert target.requests == []
    error = json.loads(capsys.readouterr().out)
    assert error["error"]["type"] == "InvalidRequestSpec"
    assert "evil.example" in error["error"]["message"]


def test_the_probe_refuses_specs_it_does_not_understand(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps([_spec(timeout=1)])))
    assert probe.main() == 1
    error = json.loads(capsys.readouterr().out)
    assert error["error"]["type"] == "InvalidRequestSpec"
    assert "timeout" in error["error"]["message"]
