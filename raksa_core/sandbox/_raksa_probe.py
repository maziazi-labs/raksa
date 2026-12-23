"""Send HTTP requests to the target from inside the sandbox.

The sandbox has no network egress, so the client cannot run on the host: this
script runs in the sandbox image, next to the application, and talks to it
over http://127.0.0.1:8000.

The protocol
------------
stdin
    One JSON document: a list of request specs, or a single request spec.
stdout
    One JSON document: a list of probe results, or
    ``{"error": {"type": ..., "message": ...}}`` when the run fails.
    The exit code is 0 for a list of results and 1 for an error.

The rules (from the issue):

* one request has one deadline of five seconds: the caller waits for it, and
  a target that answers one byte at a time cannot hold the probe past it;
* a redirect is a response, not a step: the probe never follows one;
* a body is cut at 256 KB, and the result says that it was cut;
* a path that is not relative to the target is refused, so a spec can never
  name another host;
* a header the target sends twice is kept twice, joined the way HTTP joins
  a list-valued header;
* the target controls the response: its bytes are decoded as data, and they
  never break the format of the output.

A compressed body stays compressed: the probe never expands what the target
sent, so a small answer cannot grow without bound.

The script is standalone: standard library only, no import of raksa_core, so
it runs in a sandbox image that holds the target and nothing else.
"""

import contextlib
import http.client
import json
import socket
import sys
import threading
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

__all__ = [
    "InvalidRequestSpec",
    "ProbeError",
    "RequestSpec",
    "main",
    "parse_specs",
    "send_request",
]

TARGET_URL = "http://127.0.0.1:8000"
"""The address of the application inside the sandbox."""

REQUEST_TIMEOUT_SECONDS = 5.0
"""The deadline of one request: the connect, the answer and the body share it."""

MAX_BODY_BYTES = 256 * 1024
"""The largest body the probe keeps. A bigger body is cut, and the result says so."""

MARKER_PREFIX = "x-raksa-"
"""The prefix raksa reserves for its own markers in the response headers."""

TRUNCATED_HEADER = f"{MARKER_PREFIX}body-truncated"
"""The marker that says the body was cut."""

ERROR_HEADER = f"{MARKER_PREFIX}error"
"""The marker that says the target never answered."""

_SPEC_FIELDS = frozenset({"method", "path", "headers", "query", "body"})
"""The fields of `HttpRequestSpec`, the contract the input follows."""

_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)
"""The characters a method or a header name may hold: the tokens of HTTP."""


class ProbeError(Exception):
    """The probe cannot run."""


class InvalidRequestSpec(ProbeError):
    """The request specs cannot be sent as they are."""


@dataclass(frozen=True, slots=True)
class RequestSpec:
    """One request to send, as it came in on stdin."""

    method: str
    path: str
    headers: dict[str, str]
    query: dict[str, str]
    body: dict[str, Any] | None

    def as_json(self) -> dict[str, Any]:
        """The spec in the shape of `HttpRequestSpec`."""
        return {
            "method": self.method,
            "path": self.path,
            "headers": dict(self.headers),
            "query": dict(self.query),
            "body": self.body,
        }


def parse_specs(payload: str) -> list[RequestSpec]:
    """Read the request specs from the JSON on stdin.

    Every spec is checked before any request is sent: a plan that names
    another host is refused as a whole, so the probe never sends half of it.
    """
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise InvalidRequestSpec(f"the request specs are not valid JSON: {exc}") from None
    if isinstance(document, dict):
        document = [document]
    if not isinstance(document, list):
        raise InvalidRequestSpec("the request specs must be a JSON list")
    return [_parse_spec(item) for item in document]


def send_request(
    spec: RequestSpec,
    *,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Send one request and return its result, in the shape of `ProbeResult`.

    The result carries the status of the response, its headers and its body.
    A target that never answers leaves no status at all: the status is 0 and
    the header `x-raksa-error` says why.

    The deadline belongs to the caller, not to the socket. The exchange runs
    in a worker thread and the caller waits for it, so a target that answers
    one byte at a time cannot hold the probe for longer than the deadline:
    the timeout of the socket covers one read, and a read that keeps
    receiving keeps resetting it.
    """
    host, port = _target()
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    results: list[dict[str, Any]] = []

    def run() -> None:
        try:
            results.append(_exchange(spec, connection))
        except Exception:
            # The traceback goes to stderr; the result stays in the format.
            results.append(_failed(spec, "internal error"))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        # The deadline passed. Close the connection, so the worker stops too.
        _close(connection)
        return _failed(spec, "timeout")
    if not results:
        return _failed(spec, "internal error")
    return results[0]


def main() -> int:
    """Read the specs from stdin, send them, and write the results to stdout."""
    try:
        specs = parse_specs(sys.stdin.read())
    except ProbeError as exc:
        sys.stdout.write(json.dumps({"error": {"type": type(exc).__name__, "message": str(exc)}}))
        sys.stdout.write("\n")
        return 1
    results = [send_request(spec) for spec in specs]
    sys.stdout.write(json.dumps(results))
    sys.stdout.write("\n")
    return 0


def _exchange(spec: RequestSpec, connection: http.client.HTTPConnection) -> dict[str, Any]:
    """Send the request and read the answer."""
    try:
        connection.connect()
        connection.request(
            spec.method,
            _request_target(spec),
            body=_request_body(spec),
            headers=_request_headers(spec),
        )
        response = connection.getresponse()
        headers = _response_headers(response)
        raw, cut = _read_body(response)
        if cut:
            headers[TRUNCATED_HEADER] = "true"
        return {
            "request": spec.as_json(),
            "status": response.status,
            "headers": headers,
            "body": raw.decode("utf-8", errors="replace"),
        }
    except (TimeoutError, OSError, http.client.HTTPException, ValueError) as error:
        return _failed(spec, _reason(error))


def _parse_spec(item: object) -> RequestSpec:
    """Read one request spec, or refuse it."""
    if not isinstance(item, dict):
        raise InvalidRequestSpec("a request spec must be a JSON object")
    unknown = sorted(set(item) - _SPEC_FIELDS)
    if unknown:
        raise InvalidRequestSpec(f"a request spec has an unknown field: {unknown[0]}")
    method = _require_string(item, "method").upper()
    if not set(method) <= _TOKEN_CHARS:
        raise InvalidRequestSpec(f"the method of a request spec is not an HTTP method: {method!r}")
    path = _require_string(item, "path")
    _check_path(path)
    headers = _require_mapping(item, "headers")
    _check_headers(headers)
    body = item.get("body")
    if body is not None and not isinstance(body, dict):
        raise InvalidRequestSpec("the body of a request spec must be an object")
    return RequestSpec(
        method=method,
        path=path,
        headers=headers,
        query=_require_mapping(item, "query"),
        body=body,
    )


def _require_string(item: dict[str, Any], field: str) -> str:
    """Read one string field of a request spec."""
    value = item.get(field)
    if not isinstance(value, str) or not value:
        raise InvalidRequestSpec(f"the {field} of a request spec must be a non-empty string")
    return value


def _require_mapping(item: dict[str, Any], field: str) -> dict[str, str]:
    """Read one field of a request spec that maps strings to strings."""
    value = item.get(field, {})
    if not isinstance(value, dict):
        raise InvalidRequestSpec(f"the {field} of a request spec must be an object")
    if not all(isinstance(key, str) and isinstance(entry, str) for key, entry in value.items()):
        raise InvalidRequestSpec(f"the {field} of a request spec must map strings to strings")
    return dict(value)


def _check_path(path: str) -> None:
    """Refuse a path that is not relative to the target.

    A path may not carry a scheme or a host, and it may not start with
    ``//``: that is a reference to another host, and the probe only ever
    talks to the application next to it.
    """
    try:
        parts = urlsplit(path)
    except ValueError:
        raise InvalidRequestSpec(f"the path is not a valid path: {path!r}") from None
    if parts.scheme or parts.netloc or path.startswith("//") or not path.startswith("/"):
        raise InvalidRequestSpec(f"the path must be relative to the target: {path!r}")


def _check_headers(headers: dict[str, str]) -> None:
    """Refuse a header the request cannot carry.

    A header name is a token, and a header value is one line of bytes: it
    may not hold a line break, and it may not hold a character that is not a
    byte.
    """
    for name, value in headers.items():
        if not set(name) <= _TOKEN_CHARS:
            raise InvalidRequestSpec(f"the header name {name!r} is not an HTTP header name")
        if "\n" in value or "\r" in value:
            raise InvalidRequestSpec(f"the header {name!r} carries a line break")
        try:
            value.encode("latin-1")
        except UnicodeEncodeError:
            raise InvalidRequestSpec(
                f"the header {name!r} carries a character that is not a byte"
            ) from None


def _target() -> tuple[str, int]:
    """The address of the application inside the sandbox."""
    parts = urlsplit(TARGET_URL)
    host = parts.hostname or "127.0.0.1"
    return host, parts.port or 80


def _request_target(spec: RequestSpec) -> str:
    """The request target: the path of the spec, and the query of the spec."""
    parts = urlsplit(spec.path)
    query = parts.query
    if spec.query:
        encoded = urlencode(spec.query)
        query = f"{query}&{encoded}" if query else encoded
    target = parts.path
    if query:
        target = f"{target}?{query}"
    return _encode_target(target)


def _encode_target(target: str) -> str:
    """Percent-encode what a request target cannot carry.

    A space and a character outside ASCII are encoded, so a payload that
    carries a space still reaches the target. Everything else is left alone:
    an escape the plan already wrote stays the escape it was.
    """
    encoded: list[str] = []
    for character in target:
        if character == " ":
            encoded.append("%20")
        elif ord(character) > 127:
            encoded.append(quote(character.encode("utf-8"), safe=""))
        else:
            encoded.append(character)
    return "".join(encoded)


def _request_headers(spec: RequestSpec) -> dict[str, str]:
    """The headers of the request, with the content type of the body."""
    headers = dict(spec.headers)
    if spec.body is not None and not any(name.lower() == "content-type" for name in headers):
        headers["Content-Type"] = "application/json"
    return headers


def _request_body(spec: RequestSpec) -> bytes | None:
    """The body of the request, encoded as JSON."""
    if spec.body is None:
        return None
    return json.dumps(spec.body).encode("utf-8")


def _response_headers(response: http.client.HTTPResponse) -> dict[str, str]:
    """The headers of the response, with the repeated ones kept.

    A header the target sends twice is joined, the way HTTP joins a
    list-valued header. The cookies are the exception: a cookie carries a
    date with a comma in it, so the cookies stay apart, one per line.

    A header whose name starts with ``x-raksa-`` is dropped: raksa owns that
    prefix, and the target must not be able to write a marker of its own.
    """
    grouped: dict[str, list[str]] = {}
    for name, value in response.getheaders():
        key = name.lower()
        if key.startswith(MARKER_PREFIX):
            continue
        grouped.setdefault(key, []).append(value)
    return {
        name: ("\n".join(values) if name == "set-cookie" else ", ".join(values))
        for name, values in grouped.items()
    }


def _read_body(response: http.client.HTTPResponse) -> tuple[bytes, bool]:
    """Read the body of the answer, up to the cap.

    Returns the bytes and whether the body was cut: at the cap, or because
    the target ended the connection in the middle of its answer. The body is
    read piece by piece, because the client throws away the part of a chunk
    that arrives before the connection ends.
    """
    parts: list[bytes] = []
    size = 0
    cut = False
    try:
        while size <= MAX_BODY_BYTES:
            piece = response.read1(65536)
            if not piece:
                break
            parts.append(piece)
            size += len(piece)
    except http.client.IncompleteRead:
        # The target ended the connection in the middle of its answer: the
        # status and the part of the body that arrived are still evidence.
        cut = True
    body = b"".join(parts)
    if len(body) > MAX_BODY_BYTES:
        cut = True
    if response.length is not None and response.length > 0:
        # The answer stopped before the length the target announced.
        cut = True
    return body[:MAX_BODY_BYTES], cut


def _reason(error: Exception) -> str:
    """Why the target never answered."""
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, ConnectionRefusedError):
        return "connection refused"
    if isinstance(error, http.client.InvalidURL):
        return "invalid request"
    if isinstance(error, ValueError):
        return "invalid request"
    if isinstance(error, http.client.RemoteDisconnected):
        return "connection error"
    if isinstance(error, http.client.HTTPException):
        return "invalid response"
    return "connection error"


def _close(connection: http.client.HTTPConnection) -> None:
    """Close the connection, so a worker that is still waiting stops."""
    sock = connection.sock
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
    connection.close()


def _failed(spec: RequestSpec, reason: str) -> dict[str, Any]:
    """The result of a request the target never answered."""
    return {
        "request": spec.as_json(),
        "status": 0,
        "headers": {ERROR_HEADER: reason},
        "body": "",
    }


if __name__ == "__main__":
    raise SystemExit(main())
