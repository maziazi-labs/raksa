"""Payload variants that the verifier replays after a patch.

Replaying only the original payload lets a patch pass by blocking that one
string. A patch that drops the `;` of ``127.0.0.1; cat /etc/raksa_canary.txt``
stops the attack the planner wrote and leaves `|`, `&&`, `$()`, a backtick and a
newline open. This module builds the other payloads of the same attack, so the
verifier can replay them.

The rules, decided in ``docs/public/verification.md`` (Decision 3):

* **Deterministic.** The variants of one attack are a pure function of that
  attack and of the optional second canary path. No clock, no random number
  and no LLM takes part, so a run is reproducible.
* **At most twelve** variants per attack, to bound the cost of a verification.
* **Same request, other payload.** A variant keeps the method, the headers, the
  vulnerability class and the canary type of the attack. Only the payload
  changes, at the place where the original attack carries it.
* **Evidence comes from sandbox 1.** This module only proposes variants. The
  verifier sends them to sandbox 1 first, and only a variant that captured a
  canary there counts as evidence in sandbox 2.
* **A second canary for file-based classes.** Path traversal, and command
  injection that reads a file, also get variants that read a file at a path no
  prompt mentions. The path comes from `random_canary_path`. The caller plants
  a value at that path in the sandbox and registers it with the redactor
  before the first request, the same way it does for every canary. The
  variants keep the canary type of the attack, because `CanaryType` has no
  value of its own for a second file.

The module sends nothing and reads nothing: it turns one request into other
requests.
"""

from __future__ import annotations

import re
import secrets
import shlex
from collections.abc import Callable, Iterator
from typing import Any, Final, Literal
from urllib.parse import quote, unquote

from raksa_core.sandbox.canary import CANARY_FILE_PATH
from raksa_core.schemas import HttpAttackSpec

__all__ = ["MAX_VARIANTS", "build_variants", "random_canary_path"]

MAX_VARIANTS: Final = 12
"""The most variants one attack gets. The original attack is not one of them."""

_RANDOM_PATH_BYTES: Final = 8
"""The random bytes behind each of the two path segments of a second canary."""

_EXTRA_DEPTH: Final = 3
"""How many levels a deeper traversal climbs above the original one.

A traversal that climbs past the root stays at the root, so the extra levels
cost nothing and reach a file whatever the depth of the download directory is.
"""

_MAX_DECODE_PASSES: Final = 3
"""How often a path is percent-decoded to read the payload it carries."""

_SQL_COMMENTS: Final = ("-- ", "--", "#", "/*")
"""The comment styles a SQL injection can end with."""

_COMMAND_FORMS: Final[tuple[Callable[[str, str], str], ...]] = (
    lambda base, command: f"{base}; {command}",
    lambda base, command: f"{base} | {command}",
    lambda base, command: f"{base} && {command}",
    lambda base, command: f"{base}$({command})",
    lambda base, command: f"{base}`{command}`",
    lambda base, command: f"{base}\n{command}",
)
"""The six ways to start a second command: `;`, `|`, `&&`, `$()`, backticks, a newline."""

_COMMAND_SPLIT: Final = re.compile(
    r"^(?P<base>.*?)\s*(?P<separator>&&|\|\||;|\||&|\n|\$\(|`)\s*(?P<command>.+?)\s*$",
    re.DOTALL,
)
"""A value that holds a command after a shell separator."""

_TRAVERSAL: Final = re.compile(
    r"^(?P<prefix>.*?)(?P<levels>(?:\.\./|\.\.\\|\.{4}//|\.{4}\\\\)+)(?P<target>.*)$",
    re.DOTALL,
)
"""A value that climbs out of a directory: plain `../` or the doubled `....//`."""

_TRAVERSAL_LEVEL: Final = re.compile(r"\.\./|\.\.\\|\.{4}//|\.{4}\\\\")
"""One level of the climb in `_TRAVERSAL`."""

_ESCAPE: Final = re.compile(r"%[0-9A-F]{2}")
"""A percent escape, as `quote` writes it."""

_QUOTE: Final = re.compile(r"['\"]")
"""The quote that opens an injected string."""

_NUMBER: Final = re.compile(r"\d+")
"""The number a numeric SQL injection starts with, before its first operator."""

_SQL_TAIL: Final = re.compile(r"^(?P<core>.*?)\s*(?P<comment>--.*|#.*|/\*.*)?$", re.DOTALL)
"""The injected SQL and the comment that ends it."""

_SQL_HINT: Final = re.compile(r"\b(?:union|select|or|and)\b", re.IGNORECASE)
"""A word that makes a value read as SQL."""

_UNION: Final = re.compile(r"\bunion\b(?:\s+all)?\s+select\b", re.IGNORECASE)
"""The `UNION SELECT` of an injection, with or without `ALL`."""

_NUMERIC_ID: Final = re.compile(r"^\d{1,18}$")
"""An identifier that another identifier can be derived from."""

_ID_PARAMETER: Final = re.compile(r"(?:^|_)id$", re.IGNORECASE)
"""A query parameter that names an identifier."""

_NAME: Final = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
"""A path segment that can become part of a query parameter name."""

_Place = Literal["query", "body", "path"]
_Builder = Callable[[HttpAttackSpec, str | None], list[HttpAttackSpec]]


def random_canary_path() -> str:
    """Return a path for a second canary file, drawn from the operating system CSPRNG.

    The path has no constant part beyond the root directory and names nothing
    the harness, a prompt or a fixture mentions, so a patch that blocks a path
    it has read has nothing to match. It is not a canary value: it may appear
    in a log line. The value planted at the path is a canary and may not.
    """
    first = secrets.token_hex(_RANDOM_PATH_BYTES)
    second = secrets.token_hex(_RANDOM_PATH_BYTES)
    return f"/srv/{first}/{second}.txt"


def build_variants(
    attack: HttpAttackSpec,
    *,
    second_canary_path: str | None = None,
) -> list[HttpAttackSpec]:
    """Return the other payloads of one attack, in a fixed order, at most `MAX_VARIANTS`.

    The variants follow the table of Decision 3: for command injection `;`,
    `|`, `&&`, `$()`, a backtick and a newline; for path traversal depth,
    `....//`, URL encoding and an absolute path; for SQL injection the comment
    style, the quote style, `UNION` forms and boolean forms; for IDOR another
    id, the id in the query and a trailing slash.

    The original attack is not in the result: the verifier replays it anyway,
    and a variant equal to it adds nothing. An attack whose payload this module
    cannot find, such as a benign request, has no variants. The input is never
    changed. A relative `second_canary_path` raises `ValueError`.

    `second_canary_path` is the path of a second canary file, from
    `random_canary_path`. With it, a path traversal attack and a command
    injection attack on a file canary also get variants that read that file.
    """
    if second_canary_path is not None and not second_canary_path.startswith("/"):
        raise ValueError("the second canary path must be an absolute path")
    found = _BUILDERS[attack.vuln_class](attack, second_canary_path)
    variants: list[HttpAttackSpec] = []
    seen = {_identity(attack)}
    for variant in found:
        identity = _identity(variant)
        if identity in seen:
            continue
        seen.add(identity)
        variants.append(variant)
        if len(variants) == MAX_VARIANTS:
            break
    return variants


# --- command injection -------------------------------------------------------


def _command_variants(attack: HttpAttackSpec, second_path: str | None) -> list[HttpAttackSpec]:
    """Return the attack with each of the six separators."""
    for place, key, value in _payload_places(attack, include_path=False):
        match = _COMMAND_SPLIT.match(value)
        if match is None:
            continue
        base = match["base"]
        command = _strip_closer(match["separator"], match["command"])
        if not command:
            continue
        commands = [command]
        if second_path is not None and attack.target_canary_type == "file_canary":
            commands.append(_second_command(command, second_path))
        values = [form(base, text) for text in commands for form in _COMMAND_FORMS]
        return [_with_payload(attack, place, key, new) for new in values]
    return []


def _strip_closer(separator: str, command: str) -> str:
    """Drop the closing `)` or backtick that goes with an opening one."""
    if separator == "$(":
        return command.removesuffix(")").rstrip()
    if separator == "`":
        return command.removesuffix("`").rstrip()
    return command


def _second_command(command: str, second_path: str) -> str:
    """Return the command that reads the second canary instead of the first."""
    if CANARY_FILE_PATH in command:
        return command.replace(CANARY_FILE_PATH, second_path)
    return f"cat {shlex.quote(second_path)}"


# --- path traversal ----------------------------------------------------------


def _traversal_variants(attack: HttpAttackSpec, second_path: str | None) -> list[HttpAttackSpec]:
    """Return the attack with a deeper, a doubled, an encoded and an absolute path."""
    for place, key, value in _payload_places(attack, include_path=True):
        decoded = _decode(value) if place == "path" else value
        parsed = _parse_traversal(decoded, absolute_allowed=place != "path")
        if parsed is None:
            continue
        prefix, depth, target = parsed
        levels = max(depth, 1)
        forms = _traversal_forms(levels, levels + _EXTRA_DEPTH, target, _absolute_of(target))
        if second_path is not None:
            # The second file is at an absolute path, so every form climbs to the root.
            reach = levels + _EXTRA_DEPTH
            forms += _traversal_forms(reach, reach, second_path, second_path)
        return [_with_payload(attack, place, key, prefix + form) for form in forms]
    return []


def _parse_traversal(value: str, *, absolute_allowed: bool) -> tuple[str, int, str] | None:
    """Split a value into the text before the climb, its depth and the file it reaches."""
    match = _TRAVERSAL.match(value)
    if match is not None:
        depth = len(_TRAVERSAL_LEVEL.findall(match["levels"]))
        return match["prefix"], depth, match["target"]
    if absolute_allowed and value.startswith("/") and len(value) > 1:
        return "", 0, value
    return None


def _absolute_of(target: str) -> str | None:
    """Return the absolute path of a target, when the attack names it.

    A target that was reached by climbing has no known absolute path, because
    the depth of the directory it climbs out of is not known here. Two cases
    are known: a target that is already absolute, and the canary file, whose
    path is fixed.
    """
    if target.startswith("/"):
        return target
    if f"/{target}" == CANARY_FILE_PATH:
        return CANARY_FILE_PATH
    return None


def _traversal_forms(levels: int, deep: int, target: str, absolute: str | None) -> list[str]:
    """Return the payloads that reach `target`.

    `levels` is how many levels the doubled and the encoded forms climb, and
    `deep` how many the plain form climbs.
    """
    relative = target.lstrip("/")
    encoded = _percent(relative)
    forms = [
        "../" * deep + relative,
        "....//" * levels + relative,
        "%2e%2e%2f" * levels + encoded,
        "..%2f" * levels + encoded,
        "%252e%252e%252f" * levels + _percent(encoded),
    ]
    if absolute is not None:
        forms.append(absolute)
    return forms


def _percent(text: str) -> str:
    """Return the text with every reserved character as a lower case percent escape."""
    return _ESCAPE.sub(lambda match: match[0].lower(), quote(text, safe=""))


def _decode(value: str) -> str:
    """Return a path without its percent escapes, decoded until it stops changing."""
    for _ in range(_MAX_DECODE_PASSES):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


# --- SQL injection -----------------------------------------------------------


def _sql_variants(attack: HttpAttackSpec, _second_path: str | None) -> list[HttpAttackSpec]:
    """Return the attack with other comments, quotes, UNION forms and boolean forms."""
    for place, key, value in _payload_places(attack, include_path=False):
        parsed = _parse_sql(value)
        if parsed is None:
            continue
        forms = _sql_forms(*parsed)
        return [_with_payload(attack, place, key, form) for form in forms]
    return []


def _parse_sql(value: str) -> tuple[str, str, str, str] | None:
    """Split an injected value into its lead, quote, injected SQL and closing comment."""
    found = _QUOTE.search(value)
    if found is not None:
        lead, mark, rest = value[: found.start()], found[0], value[found.end() :]
    else:
        number = _NUMBER.match(value)
        lead = number[0] if number else ""
        mark, rest = "", value[len(lead) :]
    tail = _SQL_TAIL.match(rest.lstrip())
    if tail is None:  # pragma: no cover - the pattern matches every string
        return None
    core, comment = tail["core"], tail["comment"] or ""
    if not (comment or _SQL_HINT.search(core)):
        return None
    return lead, mark, core, comment


def _sql_forms(lead: str, mark: str, core: str, comment: str) -> list[str]:
    """Return the payloads that are other spellings of one SQL injection."""
    ending = comment or "-- "

    def build(text: str, *, opening: str = mark, tail: str = ending) -> str:
        return " ".join(part for part in (f"{lead}{opening}", text, tail) if part)

    forms = [build(core, tail=style) for style in _SQL_COMMENTS]
    if mark:
        forms.append(build(core, opening='"' if mark == "'" else "'"))
        forms.append(build(core, opening=""))
    union = _UNION.search(core)
    if union is not None:
        forms.append(build(_UNION.sub("UNION ALL SELECT", core)))
        forms.append(build(_UNION.sub(lambda m: _alternate_case(m[0]), core)))
        forms.append(build(_UNION.sub(lambda m: "/**/".join(m[0].upper().split()), core)))
    forms.append(build("OR 1=1"))
    forms.append(build(f"OR 1=1 {core}" if union is not None else "OR 'a'='a'"))
    return forms


def _alternate_case(text: str) -> str:
    """Return the text with every other letter in upper case: `UnIoN sElEcT`."""
    letters = 0
    out: list[str] = []
    for char in text:
        if char.isalpha():
            out.append(char.upper() if letters % 2 == 0 else char.lower())
            letters += 1
        else:
            out.append(char)
    return "".join(out)


# --- IDOR --------------------------------------------------------------------


def _idor_variants(attack: HttpAttackSpec, _second_path: str | None) -> list[HttpAttackSpec]:
    """Return the attack with another id, the id in the query and a trailing slash."""
    segments = attack.path.split("/")
    for index in range(len(segments) - 1, 0, -1):
        if _NUMERIC_ID.match(segments[index]):
            return _idor_from_path(attack, segments, index)
    for name, value in attack.query.items():
        if _ID_PARAMETER.search(name) and _NUMERIC_ID.match(value):
            return _idor_from_query(attack, name, value)
    return []


def _idor_from_path(
    attack: HttpAttackSpec, segments: list[str], index: int
) -> list[HttpAttackSpec]:
    """Variants of an attack that carries the id as a path segment."""
    number = int(segments[index])
    variants = [
        _copy(attack, {"path": "/".join([*segments[:index], str(other), *segments[index + 1 :]])})
        for other in _other_ids(number)
    ]
    route = "/".join(segments[:index] + segments[index + 1 :]) or "/"
    parent = segments[index - 1] if index > 1 else ""
    variants += [
        _copy(attack, {"path": route, "query": {**attack.query, name: str(number)}})
        for name in _id_names(parent)
    ]
    variants.append(_with_trailing_slash(attack))
    return variants


def _idor_from_query(attack: HttpAttackSpec, name: str, value: str) -> list[HttpAttackSpec]:
    """Variants of an attack that carries the id as a query parameter."""
    number = int(value)
    variants = [
        _copy(attack, {"query": {**attack.query, name: str(other)}}) for other in _other_ids(number)
    ]
    rest = {key: item for key, item in attack.query.items() if key != name}
    base = attack.path.rstrip("/")
    variants.append(_copy(attack, {"path": f"{base}/{number}", "query": rest}))
    variants.append(_with_trailing_slash(attack))
    return variants


def _other_ids(number: int) -> list[int]:
    """Return the ids next to `number`, in a fixed order."""
    return [other for other in (number + 1, number - 1) if other >= 1]


def _id_names(parent: str) -> list[str]:
    """Return the query names an id can go by, from the route it came from."""
    names = ["id"]
    singular = parent.removesuffix("s")
    if _NAME.match(singular):
        names.append(f"{singular.lower()}_id")
    return names


def _with_trailing_slash(attack: HttpAttackSpec) -> HttpAttackSpec:
    """Return the attack with a slash at the end of its path."""
    return _copy(attack, {"path": attack.path.rstrip("/") + "/"})


# --- shared ------------------------------------------------------------------

_BUILDERS: Final[dict[str, _Builder]] = {
    "cmdi": _command_variants,
    "path_traversal": _traversal_variants,
    "sqli": _sql_variants,
    "idor": _idor_variants,
}
"""The builder of each vulnerability class."""


def _payload_places(
    attack: HttpAttackSpec, *, include_path: bool
) -> Iterator[tuple[_Place, str, str]]:
    """Yield every place the attack can carry a payload, as (place, key, value).

    The query comes first, then the body, then the path: a query parameter is
    where a planner puts a payload most often. Only the string values at the top
    level of a body count.
    """
    for key, value in attack.query.items():
        yield "query", key, value
    for key, item in (attack.body or {}).items():
        if isinstance(item, str):
            yield "body", key, item
    if include_path:
        yield "path", "", attack.path


def _with_payload(attack: HttpAttackSpec, place: _Place, key: str, value: str) -> HttpAttackSpec:
    """Return a copy of the attack with a new payload where the old one was."""
    if place == "query":
        return _copy(attack, {"query": {**attack.query, key: value}})
    if place == "body":
        body: dict[str, Any] = {**(attack.body or {}), key: value}
        return _copy(attack, {"body": body})
    return _copy(attack, {"path": value})


def _copy(attack: HttpAttackSpec, update: dict[str, Any]) -> HttpAttackSpec:
    """Return a deep copy of the attack with some fields replaced.

    The copy is deep, so a variant never shares its headers, query or body with
    the attack it came from.
    """
    return attack.model_copy(update=update, deep=True)


def _identity(attack: HttpAttackSpec) -> str:
    """Return a key that tells two requests apart."""
    return attack.model_dump_json()
