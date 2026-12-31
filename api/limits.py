"""Hard limits that protect the public demo from abuse.

The demo runs strangers' code and pays for an LLM and cloud sandboxes, so a
request goes through three checks before a scan starts:

* The request body is read chunk by chunk and refused with 413 as soon as it
  passes 32 KB. `Content-Length` is only an early hint: a chunked body without
  it is counted on the bytes that actually arrive.
* Custom scans and fixture scans have separate hourly allowances per client IP.
  The client IP is the peer address, and `X-Forwarded-For` is read only when
  that peer is a trusted proxy, so a client cannot pick its own bucket.
* A global daily budget counts scans across every IP. When it is used up, a
  custom scan is refused with 429 and a fixture scan replays the last completed
  result of that fixture with an explicit replay label.

The counters live in memory for one API process. The demo runs as a single
process with an ephemeral ledger, so a restart starts a fresh day.
"""

from __future__ import annotations

import json
import math
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from pathlib import Path
from typing import Any, Final, Literal

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api.scans import (
    MAX_CONCURRENT_SCANS,
    ScanEngine,
    ScanRequest,
    ScanService,
    contains_secret_material,
)
from raksa_core import __version__
from raksa_core.fixtures import Fixture
from raksa_core.logging import get_logger
from raksa_core.sandbox.docker_runner import DockerRunner
from raksa_core.schemas import ScanResponse, Verdict
from raksa_core.settings import Settings

__all__ = [
    "CLI_FALLBACK",
    "CUSTOM_SCANS_PER_HOUR",
    "DAILY_CUSTOM_BUDGET",
    "DAILY_FIXTURE_BUDGET",
    "DEFAULT_TRUSTED_PROXIES",
    "FIXTURE_SCANS_PER_HOUR",
    "MAX_REQUEST_BODY_BYTES",
    "REJECTED_SCANS_PER_HOUR",
    "REPLAY_NOTE",
    "REPLAY_NOTE_SURGE",
    "SECURITY_HEADERS",
    "Clock",
    "DemoLimitsMiddleware",
    "LimitsConfig",
    "ReplayScanService",
    "ScanKind",
    "SecurityHeadersMiddleware",
    "without_docker_runner",
]

LOGGER = get_logger("api.limits")

REPLAYS_DIR: Final = Path(__file__).resolve().parent / "replays"
"""Recorded answers of live scans, one JSON file per fixture id."""

MAX_REQUEST_BODY_BYTES: Final = 32 * 1024
"""The largest request body, in bytes, that the demo reads."""

CUSTOM_SCANS_PER_HOUR: Final = 10
"""Custom (pasted code) scans allowed per IP in one rolling hour."""

FIXTURE_SCANS_PER_HOUR: Final = 30
"""Fixture scans allowed per IP in one rolling hour."""

REJECTED_SCANS_PER_HOUR: Final = 30
"""Malformed scan payloads allowed per IP in one rolling hour."""

DAILY_FIXTURE_BUDGET: Final = 70
"""Fixture scans allowed for the whole process in one UTC day."""

DAILY_CUSTOM_BUDGET: Final = 30
"""Custom (pasted code) scans allowed for the whole process in one UTC day."""

RATE_WINDOW_SECONDS: Final = 3600.0
SECONDS_PER_DAY: Final = 86400.0
SURGE_RETRY_AFTER: Final = 5

_REPLAY_PREFIX: Final = "replay: a stored result is shown because "

REPLAY_NOTE: Final = f"{_REPLAY_PREFIX}the daily budget is used up"
"""The label a replayed result carries when the daily budget is used up."""

REPLAY_NOTE_SURGE: Final = f"{_REPLAY_PREFIX}the scan host is at surge concurrency"
"""The label a replayed result carries when every scan slot is busy."""


def cli_fallback(version: str = __version__) -> dict[str, str]:
    """The local commands that run Raksa, pinned to `version`."""
    source = f"git+https://github.com/maziazi-labs/raksa.git@v{version}"
    return {
        "check": f'uvx --from "{source}" raksa check .',
        "gate": f'uvx --from "{source}" raksa gate .',
    }


CLI_FALLBACK: Final[Mapping[str, str]] = cli_fallback()
"""The local commands offered when the demo cannot start a scan."""

DEFAULT_TRUSTED_PROXIES: Final[tuple[str, ...]] = ("127.0.0.0/8", "::1/128")
"""Where the reverse proxy of a container or hosting platform may run.

Loopback only by default: a peer on a private network is not trusted unless
`RAKSA_TRUSTED_PROXY_CIDRS` names its range. `X-Forwarded-For` is ignored from
any other peer address, so a public client cannot change its own rate-limit
bucket with a forged header.
"""

SECURITY_HEADERS: Final[Mapping[str, str]] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}
"""Headers added to every HTTP response, including the 413 and 429 rejections."""

Clock = Callable[[], float]
"""A source of seconds since the epoch. `time.time` in production, a fake in tests."""

ScanKind = Literal["custom", "fixture", "rejected"]

_Address = IPv4Address | IPv6Address
_Network = IPv4Network | IPv6Network
_RateSlot = tuple[tuple[str, str], float]
_SCAN_PATH: Final = "/api/v1/scans"


@dataclass(frozen=True, slots=True)
class LimitsConfig:
    """The numbers of the demo limits.

    Tests replace them to keep a test fast; the defaults are the numbers of the
    public demo.
    """

    max_body_bytes: int = MAX_REQUEST_BODY_BYTES
    custom_scans_per_hour: int = CUSTOM_SCANS_PER_HOUR
    fixture_scans_per_hour: int = FIXTURE_SCANS_PER_HOUR
    rejected_scans_per_hour: int = REJECTED_SCANS_PER_HOUR
    daily_fixture_budget: int = DAILY_FIXTURE_BUDGET
    daily_custom_budget: int = DAILY_CUSTOM_BUDGET
    window_seconds: float = RATE_WINDOW_SECONDS
    trusted_proxies: tuple[str, ...] = DEFAULT_TRUSTED_PROXIES


@dataclass(frozen=True, slots=True)
class _Rejection:
    """A refused request, and what the response says."""

    status: int
    detail: str
    retry_after: int | None = None
    fallback: Mapping[str, str] | None = None


class _BodyTooLarge(Exception):
    """The body crossed the byte limit while it was being read."""


class SecurityHeadersMiddleware:
    """Add the security headers to every HTTP response of the API."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": _with_security_headers(message.get("headers", [])),
                }
            await send(message)

        await self.app(scope, receive, send_with_headers)


_CLEAN_VERDICTS: Final[frozenset[Verdict]] = frozenset(
    {"PATCHED_VERIFIED", "PASS_NO_EXPLOIT_CONFIRMED"}
)


@dataclass(frozen=True, slots=True)
class _Recording:
    """A completed result from a live scan, and the day it was recorded."""

    response: ScanResponse
    recorded_on: str


def _load_recordings(directory: Path) -> dict[str, _Recording]:
    """Read the recorded scan files. A file that fails `ScanResponse` is not served."""
    recordings: dict[str, _Recording] = {}
    for path in sorted(directory.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("the recording is not a JSON object")
            response = ScanResponse.model_validate(raw["response"])
            recorded_on = raw["recorded_at"]
            commit = raw["commit"]
            mode = raw["execution_mode"]
            if raw.get("fixture_id") != path.stem:
                raise ValueError("fixture_id does not match the file name")
            if not isinstance(recorded_on, str) or not isinstance(commit, str) or not commit:
                raise ValueError("the recording misses its date or commit")
            date.fromisoformat(recorded_on)
            if mode != response.execution_mode or response.status != "COMPLETED":
                raise ValueError("the recording does not match its metadata")
        except (OSError, ValueError, KeyError, TypeError):
            LOGGER.warning("ignoring the invalid replay recording %s", path.name)
            continue
        recordings[path.stem] = _Recording(response=response, recorded_on=recorded_on)
    return recordings


class ReplayScanService(ScanService):
    """A scan service that remembers the last completed result of each fixture.

    When the daily budget is used up or the host is at surge capacity, a
    fixture request returns a stored result instead of starting a paid scan.
    A fixture this process has not run yet falls back to its recording in
    `api/replays/`, captured from a live scan. A fixture with neither has no
    replay and is never given an invented answer.
    """

    def __init__(
        self,
        settings: Settings,
        engine: ScanEngine,
        *,
        fixtures: Mapping[str, Fixture] | None = None,
    ) -> None:
        super().__init__(settings, engine, fixtures=fixtures)
        self._fixture_of_scan: dict[str, str] = {}
        self._replays: dict[str, _Recording] = {}
        self._recordings: dict[str, _Recording] = {}

    async def start(self) -> None:
        await super().start()
        self._recordings = _load_recordings(REPLAYS_DIR)

    async def submit(self, request: ScanRequest) -> ScanResponse:
        queued = await super().submit(request)
        if request.fixture_id is not None:
            self._fixture_of_scan[queued.scan_id] = request.fixture_id
        return queued

    def _remember(self, scan: ScanResponse) -> None:
        super()._remember(scan)
        fixture_id = self._fixture_of_scan.get(scan.scan_id)
        if fixture_id is None:
            return
        if self._is_clean_replay(fixture_id, scan):
            self._replays[fixture_id] = _Recording(
                response=scan, recorded_on=datetime.now(UTC).date().isoformat()
            )
        if scan.status in {"COMPLETED", "FAILED"}:
            del self._fixture_of_scan[scan.scan_id]

    def _is_clean_replay(self, fixture_id: str, scan: ScanResponse) -> bool:
        """Whether a live scan may replace the stored result of its fixture.

        A clean verdict that disagrees with the recording is not that fixture's
        expected result, so it must not replace the replay.
        """
        if scan.status != "COMPLETED" or scan.verdict not in _CLEAN_VERDICTS:
            return False
        recorded = self._recordings.get(fixture_id)
        return recorded is None or scan.verdict == recorded.response.verdict

    def replay(self, fixture_id: str, note: str = REPLAY_NOTE) -> ScanResponse | None:
        """A labeled copy of the last clean result, else of the recorded scan.

        The copy is remembered, so `GET /api/v1/scans/{id}` and the export
        answer for the id that the replay POST returned.
        """
        recording = self._replays.get(fixture_id) or self._recordings.get(fixture_id)
        if recording is None:
            return None
        replayed = recording.response.model_copy(
            update={
                "review_reason": _replay_reason(
                    note, recording.recorded_on, recording.response.review_reason
                )
            }
        )
        if replayed.scan_id not in self._scans:
            self._scans[replayed.scan_id] = replayed
        return replayed


class DemoLimitsMiddleware:
    """Enforce the body size, per-IP hourly limits and the daily scan budget."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        config: LimitsConfig,
        clock: Clock = time.time,
    ) -> None:
        self.app = app
        self.config = config
        self._clock = clock
        self._trusted_networks = _parse_networks(config.trusted_proxies)
        self._rate = _RateLimiter(
            {
                "custom": config.custom_scans_per_hour,
                "fixture": config.fixture_scans_per_hour,
                "rejected": config.rejected_scans_per_hour,
            },
            config.window_seconds,
            clock,
        )
        self._fixture_budget = _DailyBudget(config.daily_fixture_budget, clock)
        self._custom_budget = _DailyBudget(config.daily_custom_budget, clock)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_length = _content_length(scope)
        if content_length is not None and content_length > self.config.max_body_bytes:
            await _send_rejection(send, _too_large(self.config.max_body_bytes))
            return

        try:
            body = await _read_body(receive, self.config.max_body_bytes)
        except _BodyTooLarge:
            await _send_rejection(send, _too_large(self.config.max_body_bytes))
            return

        forwarded_receive = _replay_receive(body, receive)
        target = _scan_kind(scope, body)
        if target is None:
            await self.app(scope, forwarded_receive, send)
            return

        kind, fixture_id = target
        client_ip = _client_ip(scope, self._trusted_networks)
        rate_slot = self._rate.reserve(client_ip, kind)
        if rate_slot is None:
            await _send_rejection(
                send,
                _Rejection(
                    429,
                    "too many scans from this address; try again later",
                    retry_after=self._rate.retry_after(client_ip, kind),
                ),
            )
            return

        if kind == "rejected":
            # The API rejects this payload with 422, so it never touches the budget.
            await self.app(scope, forwarded_receive, send)
            return

        surge = _active_scans(scope) >= MAX_CONCURRENT_SCANS
        budget: _DailyBudget
        if kind == "fixture":
            if surge:
                replay = self._stored_fixture(scope, fixture_id, REPLAY_NOTE_SURGE)
                if replay is not None:
                    await _send_replay(send, replay)
                    return
                self._rate.release(rate_slot)
                await _send_rejection(
                    send,
                    _Rejection(
                        429,
                        "the scan host is at surge concurrency; try again later",
                        retry_after=SURGE_RETRY_AFTER,
                        fallback=CLI_FALLBACK,
                    ),
                )
                return
            budget = self._fixture_budget
            budget_slot = budget.reserve()
            if budget_slot is None:
                replay = self._stored_fixture(scope, fixture_id, REPLAY_NOTE)
                if replay is not None:
                    await _send_replay(send, replay)
                    return
                self._rate.release(rate_slot)
                await _send_rejection(
                    send,
                    _Rejection(
                        429,
                        "the daily fixture scan budget is used up; try again later",
                        retry_after=budget.retry_after(),
                        fallback=CLI_FALLBACK,
                    ),
                )
                return
        else:
            if surge:
                self._rate.release(rate_slot)
                await _send_rejection(
                    send,
                    _Rejection(
                        429,
                        "the scan host is at surge concurrency; try again later",
                        retry_after=SURGE_RETRY_AFTER,
                        fallback=CLI_FALLBACK,
                    ),
                )
                return
            budget = self._custom_budget
            budget_slot = budget.reserve()
            if budget_slot is None:
                self._rate.release(rate_slot)
                await _send_rejection(
                    send,
                    _Rejection(
                        429,
                        "the daily custom scan budget is used up; try again later",
                        retry_after=budget.retry_after(),
                        fallback=CLI_FALLBACK,
                    ),
                )
                return

        try:
            status = await self._forward(scope, forwarded_receive, send)
        except BaseException:
            self._rate.release(rate_slot)
            budget.release(budget_slot)
            raise

        if status != 202:
            self._rate.release(rate_slot)
            budget.release(budget_slot)

    async def _forward(self, scope: Scope, receive: Receive, send: Send) -> int | None:
        status: int | None = None

        async def observe(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        await self.app(scope, receive, observe)
        return status

    def _stored_fixture(
        self, scope: Scope, fixture_id: str | None, note: str = REPLAY_NOTE
    ) -> ScanResponse | None:
        if fixture_id is None:
            return None
        app = scope.get("app")
        service = getattr(getattr(app, "state", None), "scans", None)
        if not isinstance(service, ReplayScanService):
            return None
        return service.replay(fixture_id, note)


def without_docker_runner(engine: ScanEngine) -> ScanEngine:
    """Return `engine` with every `DockerRunner` removed.

    The public demo never runs pasted code with Docker on the API host. The
    settings and `select_runner` already keep Docker out; this is the last
    guard for an engine that was built or injected another way.
    """
    runners = tuple(runner for runner in engine.runners if not isinstance(runner, DockerRunner))
    if len(runners) == len(engine.runners):
        return engine
    return replace(engine, runners=runners)


def _active_scans(scope: Scope) -> int:
    app = scope.get("app")
    service = getattr(getattr(app, "state", None), "scans", None)
    active = getattr(service, "active_scans", None)
    return active if isinstance(active, int) else 0


def _too_large(limit: int) -> _Rejection:
    return _Rejection(413, f"the request body is larger than {limit} bytes")


async def _read_body(receive: Receive, limit: int) -> bytes:
    chunks = bytearray()
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunk = message.get("body", b"")
        if len(chunks) + len(chunk) > limit:
            raise _BodyTooLarge
        chunks.extend(chunk)
        if not message.get("more_body", False):
            break
    return bytes(chunks)


def _replay_receive(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


def _content_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", []):
        if name.lower() == b"content-length":
            try:
                length = int(value)
            except ValueError:
                return None
            return length if length >= 0 else None
    return None


def _scan_kind(scope: Scope, body: bytes) -> tuple[ScanKind, str | None] | None:
    """Classify a scan submission from the bytes that arrived, never from headers.

    A POST to the scan path that cannot name exactly one target is `rejected`:
    it gets the generic rate limit, and the API refuses it with 422.
    """
    if scope.get("method") != "POST" or scope.get("path", "").rstrip("/") != _SCAN_PATH:
        return None
    try:
        payload: Any = json.loads(body)
    except ValueError:
        return "rejected", None
    if not isinstance(payload, dict):
        return "rejected", None
    has_bundle = payload.get("bundle") is not None
    has_fixture = payload.get("fixture_id") is not None
    if has_bundle == has_fixture:
        return "rejected", None
    if has_bundle:
        if _payload_has_secret(payload):
            return "rejected", None
        return "custom", None
    fixture_id = payload.get("fixture_id")
    if not isinstance(fixture_id, str):
        return "rejected", None
    return "fixture", fixture_id


def _payload_has_secret(payload: Mapping[str, Any]) -> bool:
    """Whether the pasted bundle carries a high-confidence secret prefix."""
    bundle = payload.get("bundle")
    if not isinstance(bundle, Mapping):
        return False
    files = bundle.get("files")
    if not isinstance(files, Mapping):
        return False
    return any(isinstance(text, str) and contains_secret_material(text) for text in files.values())


class _RateLimiter:
    """A rolling-window counter per (client IP, scan kind)."""

    def __init__(self, limits: Mapping[str, int], window: float, clock: Clock) -> None:
        self._limits = dict(limits)
        self._window = window
        self._clock = clock
        self._hits: dict[tuple[str, str], deque[float]] = {}
        self._last_sweep = clock()

    def reserve(self, ip: str, kind: str) -> _RateSlot | None:
        now = self._clock()
        self._sweep(now)
        key = (ip, kind)
        hits = self._hits.setdefault(key, deque())
        self._prune(hits, now)
        if len(hits) >= self._limits[kind]:
            return None
        hits.append(now)
        return key, now

    def retry_after(self, ip: str, kind: str) -> int:
        now = self._clock()
        hits = self._hits.get((ip, kind))
        if hits is None:
            return 1
        self._prune(hits, now)
        if not hits:
            return 1
        return max(1, math.ceil(hits[0] + self._window - now))

    def release(self, slot: _RateSlot) -> None:
        key, stamp = slot
        hits = self._hits.get(key)
        if hits is not None:
            with suppress(ValueError):
                hits.remove(stamp)

    def _prune(self, hits: deque[float], now: float) -> None:
        cutoff = now - self._window
        while hits and hits[0] <= cutoff:
            hits.popleft()

    def _sweep(self, now: float) -> None:
        if now - self._last_sweep < self._window:
            return
        self._last_sweep = now
        for key in list(self._hits):
            hits = self._hits[key]
            self._prune(hits, now)
            if not hits:
                del self._hits[key]


@dataclass(frozen=True, slots=True)
class _BudgetSlot:
    """One reserved scan, tied to the UTC day it was reserved on."""

    day: int


class _DailyBudget:
    """A counter that resets at 00:00 UTC."""

    def __init__(self, limit: int, clock: Clock) -> None:
        self._limit = limit
        self._clock = clock
        self._day: int | None = None
        self._used = 0

    def reserve(self) -> _BudgetSlot | None:
        day, _ = self._roll()
        if self._used >= self._limit:
            return None
        self._used += 1
        return _BudgetSlot(day)

    def release(self, slot: _BudgetSlot) -> None:
        day, _ = self._roll()
        if slot.day == day and self._used > 0:
            self._used -= 1

    def retry_after(self) -> int:
        day, now = self._roll()
        return max(1, math.ceil((day + 1) * SECONDS_PER_DAY - now))

    def _roll(self) -> tuple[int, float]:
        now = self._clock()
        day = math.floor(now / SECONDS_PER_DAY)
        if day != self._day:
            self._day = day
            self._used = 0
        return day, now


def _parse_networks(patterns: Iterable[str]) -> tuple[_Network, ...]:
    networks: list[_Network] = []
    for pattern in patterns:
        try:
            networks.append(ip_network(pattern, strict=False))
        except ValueError as error:
            raise ValueError(f"invalid trusted proxy address {pattern!r}") from error
    return tuple(networks)


def _address(host: str) -> _Address | None:
    try:
        return ip_address(host)
    except ValueError:
        return None


def _client_ip(scope: Scope, networks: tuple[_Network, ...]) -> str:
    """The client address, trusting `X-Forwarded-For` only from a trusted proxy.

    The proxy must overwrite the header with the client address. Only the last
    entry counts, so a client-supplied chain cannot pick its own bucket.
    """
    peer = scope.get("client")
    peer_host = str(peer[0]) if peer else "unknown"
    if not _is_trusted(peer_host, networks):
        return _normalise(peer_host)
    forwarded = [
        value.decode("latin-1")
        for name, value in scope.get("headers", [])
        if name.lower() == b"x-forwarded-for"
    ]
    chain = [part.strip() for value in forwarded for part in value.split(",") if part.strip()]
    if not chain:
        return _normalise(peer_host)
    last = chain[-1]
    return _normalise(last) if _address(last) is not None else _normalise(peer_host)


def _normalise(host: str) -> str:
    """The rate-limit bucket of an address.

    One IPv6 client usually controls a whole /64, so an IPv6 bucket is its /64
    prefix: rotating the interface address inside the prefix must not buy a new
    hourly allowance. An IPv4 address is its own bucket, including one carried in
    an IPv4-mapped IPv6 address.
    """
    address = _address(host)
    if address is None:
        return host
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped.compressed
        return IPv6Network((address, 64), strict=False).compressed
    return address.compressed


def _is_trusted(host: str, networks: tuple[_Network, ...]) -> bool:
    address = _address(host)
    return address is not None and _is_network_member(address, networks)


def _is_network_member(address: _Address, networks: tuple[_Network, ...]) -> bool:
    return any(address in network for network in networks)


def _with_security_headers(headers: Iterable[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    ours = {name.lower().encode("latin-1") for name in SECURITY_HEADERS}
    merged = [(name, value) for name, value in headers if name.lower() not in ours]
    merged.extend(
        (name.lower().encode("latin-1"), value.encode("latin-1"))
        for name, value in SECURITY_HEADERS.items()
    )
    return merged


async def _send_rejection(send: Send, rejection: _Rejection) -> None:
    headers = {"Retry-After": str(rejection.retry_after)} if rejection.retry_after else None
    payload: dict[str, Any] = {"detail": rejection.detail}
    if rejection.fallback is not None:
        payload["fallback"] = dict(rejection.fallback)
    await _send_json(send, rejection.status, payload, headers=headers)


def _replay_reason(note: str, recorded_on: str, previous: str | None) -> str:
    """The replay label, naming the day of the recording and any prior reason."""
    text = f"{note} (recorded {recorded_on})"
    if previous and not previous.startswith(_REPLAY_PREFIX):
        return f"{text} ({previous})"
    return text


async def _send_replay(send: Send, scan: ScanResponse) -> None:
    await _send_json(
        send,
        200,
        scan.model_dump(mode="json"),
        headers={
            "X-Raksa-Replay": "true",
            "X-Raksa-Replay-Of": scan.scan_id,
        },
    )


async def _send_json(
    send: Send,
    status: int,
    payload: Any,
    *,
    headers: Mapping[str, str] | None = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    response_headers: dict[str, str] = {
        "content-type": "application/json",
        "content-length": str(len(body)),
        "cache-control": "no-store",
    }
    if headers:
        response_headers.update({name.lower(): value for name, value in headers.items()})
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (name.encode("latin-1"), value.encode("latin-1"))
                for name, value in response_headers.items()
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
