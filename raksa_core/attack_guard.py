"""Stage 2: validate an attack plan before any request leaves the machine.

An attack plan is written by an LLM, so it is untrusted input like any other
generated text: it can name a host that has nothing to do with the target, it
can send a payload the size of the repository, and it can prove nothing at all
by logging in as the second tenant whose token happens to sit in the source.

The guard is deterministic. It reads the plan and the routes of the target and
returns the plan that may run:

- For an ``idor`` attack the harness sets tenant A's credentials itself, so
  every authentication header, cookie and token parameter is removed from the
  plan. A plan that carries tenant B's token proves nothing and is dropped
  down to an ordinary request for another tenant's record.
- An attack whose method and path match no known route is dropped, because it
  cannot reach anything. A route recon could not resolve is dynamic, and a
  dynamic route never disproves an attack.
- An absolute URL, an oversized body and a plan with more requests than the
  limit are rejected: they either leave the target or waste the budget.
- Every request that was dropped is reported in the trace with its reason.

The limits are the ones the attack planner itself works under: eight attacks
and four smoke requests per plan.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from raksa_core.logging import body_size, get_logger, preview
from raksa_core.schemas import AttackPlan, EndpointInfo, HttpAttackSpec, HttpRequestSpec

LOGGER = get_logger("core.attack_guard")

__all__ = [
    "DYNAMIC_ROUTE",
    "DroppedRequest",
    "GuardLimits",
    "validate_attack_plan",
]

#: The path recon reports for a route whose path it could not resolve.
DYNAMIC_ROUTE: Final = "<dynamic>"

#: The method recon reports for a route whose methods it could not resolve.
_DYNAMIC_METHOD: Final = "<dynamic>"

#: The same markers, uppercased: the guard compares methods in upper case.
_DYNAMIC_METHOD_UPPER: Final = _DYNAMIC_METHOD.upper()
_DYNAMIC_ROUTE_UPPER: Final = DYNAMIC_ROUTE.upper()

#: The largest body one request may carry, in bytes.
DEFAULT_MAX_BODY_BYTES: Final = 65_536

#: A path that carries a scheme of its own: it leaves the target.
_ABSOLUTE_URL: Final = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")

#: A path that names a path parameter, such as ``{user_id}`` or ``{rest:path}``.
_PATH_PARAM: Final = re.compile(r"^\{[^}]*\}$")

#: The path parameter that swallows every remaining segment.
_GREEDY_PARAM: Final = ":path}"

#: The names that carry a credential, in a header or in a parameter.
_AUTH_NAMES: Final = frozenset(
    {
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "credentials",
        "id_token",
        "jwt",
        "key",
        "password",
        "proxy_authorization",
        "refresh_token",
        "secret",
        "session",
        "session_id",
        "set_cookie",
        "sid",
        "token",
        "x_access_token",
        "x_api_key",
        "x_auth_token",
        "x_password",
        "x_session_id",
        "x_token",
    }
)

#: The body fields that carry a credential. ``key``, ``session`` and ``sid``
#: are left alone: in a body they are as often application data.
_AUTH_BODY_NAMES: Final = _AUTH_NAMES - {"key", "session", "sid"}

#: The names that carry a credential whatever they are called.
_AUTH_NAME_PATTERN: Final = re.compile(
    r"token|password|passwd|secret|apikey|api_key|credential|jwt",
    re.IGNORECASE,
)

RequestKind = Literal["attack", "smoke_request"]


@dataclass(frozen=True, slots=True)
class GuardLimits:
    """The limits one plan must respect.

    The defaults are the limits the attack planner works under: eight attacks
    and four smoke requests. The body limit keeps a plan from streaming a
    payload into the sandbox.
    """

    max_attacks: int = 8
    max_smoke_requests: int = 4
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES


@dataclass(frozen=True, slots=True)
class DroppedRequest:
    """One request the guard removed from a plan, and why.

    The path is the path of the plan, not the path of a request that ran.
    """

    kind: RequestKind
    method: str
    path: str
    reason: str


def validate_attack_plan(
    plan: AttackPlan,
    *,
    routes: Sequence[EndpointInfo] = (),
    limits: GuardLimits | None = None,
    on_drop: Callable[[DroppedRequest], None] | None = None,
) -> AttackPlan:
    """Return the plan that may run, with every unsafe request removed.

    `routes` are the routes of the target, as recon found them. When no route
    is known, no attack is dropped for an unknown route: the guard disproves
    nothing it cannot see. A route whose path or method recon could not resolve
    is dynamic, and a dynamic route never disproves an attack either.

    Every dropped request is reported to the logger of this module and, when
    `on_drop` is given, to that callback, so the scan trace can carry what was
    dropped and why.
    """
    effective_limits = limits if limits is not None else GuardLimits()
    matcher = _RouteMatcher(routes)

    attacks: list[HttpAttackSpec] = []
    for attack in plan.attacks:
        if not _is_allowed(
            attack, matcher=matcher, limits=effective_limits, kind="attack", on_drop=on_drop
        ):
            continue
        attacks.append(_without_credentials(attack))

    smoke_requests: list[HttpRequestSpec] = []
    for request in plan.benign_smoke_requests:
        if _is_allowed(
            request, matcher=matcher, limits=effective_limits, kind="smoke_request", on_drop=on_drop
        ):
            smoke_requests.append(request)

    kept_attacks = _within_limit(attacks, effective_limits.max_attacks, "attack", on_drop)
    kept_smoke = _within_limit(
        smoke_requests, effective_limits.max_smoke_requests, "smoke_request", on_drop
    )
    return AttackPlan(attacks=kept_attacks, benign_smoke_requests=kept_smoke)


def _is_allowed(
    spec: HttpRequestSpec,
    *,
    matcher: _RouteMatcher,
    limits: GuardLimits,
    kind: RequestKind,
    on_drop: Callable[[DroppedRequest], None] | None,
) -> bool:
    """Tell whether one request may run, and report it when it may not."""
    if _is_absolute_url(spec.path):
        _drop(kind, spec, "absolute_url", on_drop)
        return False
    if body_size(spec.body) > limits.max_body_bytes:
        _drop(kind, spec, "body_too_large", on_drop)
        return False
    if not matcher.matches(spec.method, spec.path):
        _drop(kind, spec, "unknown_route", on_drop)
        return False
    return True


def _within_limit[SpecT: HttpRequestSpec](
    specs: Sequence[SpecT],
    limit: int,
    kind: RequestKind,
    on_drop: Callable[[DroppedRequest], None] | None,
) -> list[SpecT]:
    """Keep at most `limit` requests and report the ones in excess."""
    kept: list[SpecT] = []
    for index, spec in enumerate(specs):
        if index < limit:
            kept.append(spec)
        else:
            _drop(kind, spec, "request_limit", on_drop)
    return kept


def _drop(
    kind: RequestKind,
    spec: HttpRequestSpec,
    reason: str,
    on_drop: Callable[[DroppedRequest], None] | None,
) -> None:
    """Report one dropped request in the trace of the scan."""
    LOGGER.warning(
        "dropped %s: %s",
        kind,
        reason,
        extra={
            "drop_reason": reason,
            "drop_kind": kind,
            "drop_method": spec.method,
            "drop_path": preview(spec.path),
        },
    )
    if on_drop is not None:
        on_drop(DroppedRequest(kind=kind, method=spec.method, path=spec.path, reason=reason))


def _is_absolute_url(path: str) -> bool:
    """Tell whether a path names a host, so that it leaves the target."""
    return bool(_ABSOLUTE_URL.match(path)) or path.startswith("//")


def _without_credentials(spec: HttpAttackSpec) -> HttpAttackSpec:
    """Remove every credential from an idor attack.

    The harness sets tenant A's credentials itself, so a plan that carries a
    token proves nothing: it is a legitimate read of another tenant's record.
    A path that carries its own query is cleaned as well, because a token in
    the path is a token the client sends.
    """
    if spec.vuln_class != "idor":
        return spec
    headers = {name: value for name, value in spec.headers.items() if not _is_auth_name(name)}
    query = {name: value for name, value in spec.query.items() if not _is_auth_name(name)}
    path, removed_from_path = _path_without_credentials(spec.path)
    body = _without_body_credentials(spec.body)
    removed = (
        len(spec.headers)
        - len(headers)
        + len(spec.query)
        - len(query)
        + removed_from_path
        + _removed_fields(spec.body, body)
    )
    if removed:
        LOGGER.info(
            "removed %s credential field(s) from an idor attack",
            removed,
            extra={"removed_credentials": removed, "drop_path": preview(path)},
        )
    return spec.model_copy(update={"path": path, "headers": headers, "query": query, "body": body})


def _path_without_credentials(path: str) -> tuple[str, int]:
    """Remove the credential parameters of a path that carries its own query.

    The remaining parameters keep their own encoding: only the credentials are
    taken out. The fragment is dropped, because a client never sends it.
    """
    without_fragment = path.split("#", 1)[0]
    base, separator, query = without_fragment.partition("?")
    if not separator:
        return base, 0
    kept: list[str] = []
    removed = 0
    for parameter in query.split("&"):
        name, _, _value = parameter.partition("=")
        if _is_auth_name(urllib.parse.unquote_plus(name)):
            removed += 1
            continue
        kept.append(parameter)
    if not kept:
        return base, removed
    return f"{base}?{'&'.join(kept)}", removed


def _is_auth_name(name: str) -> bool:
    """Tell whether a header or a parameter carries a credential."""
    normalized = name.strip().lower().replace("-", "_")
    return normalized in _AUTH_NAMES or bool(_AUTH_NAME_PATTERN.search(normalized))


def _is_auth_body_name(name: str) -> bool:
    """Tell whether a body field carries a credential."""
    normalized = name.strip().lower().replace("-", "_")
    if normalized in _AUTH_BODY_NAMES:
        return True
    return bool(_AUTH_NAME_PATTERN.search(normalized))


def _without_body_credentials(body: Any) -> Any:
    """Remove every credential from a request body, at any depth."""
    if isinstance(body, Mapping):
        return {
            name: _without_body_credentials(value)
            for name, value in body.items()
            if not _is_auth_body_name(str(name))
        }
    if isinstance(body, list):
        return [_without_body_credentials(value) for value in body]
    if isinstance(body, tuple):
        return tuple(_without_body_credentials(value) for value in body)
    return body


def _removed_fields(body: Any, stripped: Any) -> int:
    """The number of fields that the body lost, at any depth."""
    if isinstance(body, Mapping) and isinstance(stripped, Mapping):
        removed = len(body) - len(stripped)
        for name, value in body.items():
            if name not in stripped:
                continue
            removed += _removed_fields(value, stripped[name])
        return removed
    if isinstance(body, list) and isinstance(stripped, list):
        return sum(_removed_fields(value, kept) for value, kept in zip(body, stripped, strict=True))
    return 0


class _RouteMatcher:
    """Tell whether a request reaches a route of the target."""

    def __init__(self, routes: Sequence[EndpointInfo]) -> None:
        self._routes = [(route.method.upper(), route.path) for route in routes]

    def matches(self, method: str, path: str) -> bool:
        """Tell whether the method and the path reach a known route.

        Nothing known means nothing disproved: without a route the guard
        cannot call an attack unreachable. A route whose path or method recon
        could not resolve is dynamic, and a dynamic route never disproves an
        attack either.
        """
        if not self._routes:
            return True
        wanted = method.upper()
        for route_method, route_path in self._routes:
            if route_method != _DYNAMIC_METHOD_UPPER and route_method != wanted:
                continue
            if route_path.upper() == _DYNAMIC_ROUTE_UPPER:
                return True
            if _path_matches(route_path, path):
                return True
        return False


def _path_matches(route_path: str, request_path: str) -> bool:
    """Tell whether a request path reaches a route path.

    A path parameter matches one segment, and a greedy parameter matches every
    segment that is left.
    """
    route_segments = _segments(route_path)
    request_segments = _segments(request_path)
    index = 0
    for segment in route_segments:
        if index >= len(request_segments):
            return False
        if _PATH_PARAM.match(segment):
            if _GREEDY_PARAM in segment:
                return True
            index += 1
            continue
        if segment != request_segments[index]:
            return False
        index += 1
    return index == len(request_segments)


def _segments(path: str) -> list[str]:
    """The segments of a path, without the query and the fragment."""
    without_query = path.split("?", 1)[0].split("#", 1)[0]
    return [segment for segment in without_query.split("/") if segment]
