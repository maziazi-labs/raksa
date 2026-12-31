"""Read-only Docs routes backed by the `gitbook` branch on GitHub.

The book lives in that branch and nowhere else. A page can be read only when
`SUMMARY.md` lists its path as a whole string, checked before any request for
the page. Pages and the menu are cached for five minutes. When a refresh fails,
the last copy in memory is served and marked as `cache`; with no copy yet the
route answers 503 with the address of the book.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Literal
from urllib.parse import unquote

import httpx
import yaml
from fastapi import APIRouter, HTTPException

from raksa_core.schemas import Contract

__all__ = [
    "BOOK_URL",
    "CACHE_SECONDS",
    "MAX_RESPONSE_BYTES",
    "RAW_BASE_URL",
    "REQUEST_TIMEOUT_SECONDS",
    "DocGroup",
    "DocLink",
    "DocPage",
    "DocsMenu",
    "create_docs_router",
]

RAW_BASE_URL: Final = "https://raw.githubusercontent.com/maziazi-labs/raksa/gitbook/"
"""The only host, repository and branch a Docs read may touch."""

BOOK_URL: Final = "https://github.com/maziazi-labs/raksa/tree/gitbook"
"""Where a reader goes when GitHub has not answered and there is no saved copy."""

CACHE_SECONDS: Final = 300.0
"""How long a menu or page copy is fresh."""

REQUEST_TIMEOUT_SECONDS: Final = 5.0
"""The longest a single GitHub read may take."""

MAX_RESPONSE_BYTES: Final = 256 * 1024
"""The largest page or summary accepted from GitHub."""

SUMMARY_PATH: Final = "SUMMARY.md"

_RAW_PATH_PREFIX: Final = "/maziazi-labs/raksa/gitbook/"
_GROUP_HEADING: Final = re.compile(r"^##\s+(.+?)\s*$")
_LIST_LINK: Final = re.compile(r"^\s*[*+-]\s+\[([^\]]+)\]\(([^)]+)\)\s*$")
_FRONT_MATTER: Final = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.DOTALL)


class DocLink(Contract):
    title: str
    path: str


class DocGroup(Contract):
    title: str
    pages: list[DocLink]


class DocsMenu(Contract):
    groups: list[DocGroup]


class DocPage(Contract):
    title: str
    description: str
    markdown: str
    source: Literal["github", "cache"]
    fetched_at: datetime


@dataclass(frozen=True, slots=True)
class _Link:
    title: str
    path: str


@dataclass(frozen=True, slots=True)
class _Group:
    title: str
    pages: tuple[_Link, ...]


@dataclass(frozen=True, slots=True)
class _Summary:
    groups: tuple[_Group, ...]
    by_path: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class _Page:
    title: str
    description: str
    markdown: str


@dataclass(frozen=True, slots=True)
class _CachedPage:
    page: _Page
    fetched_at: float


class _FetchError(Exception):
    """GitHub did not answer with a usable page."""


def _unavailable() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail=f"docs are unavailable; read the book at {BOOK_URL}",
    )


def _not_found() -> HTTPException:
    return HTTPException(status_code=404, detail="unknown doc page")


def _is_candidate_path(path: str) -> bool:
    """Whether `path` is a plain relative `.md` path, checked after decoding."""
    if not path.endswith(".md"):
        return False
    decoded = path
    for _ in range(3):
        if (
            not decoded
            or decoded.startswith("/")
            or "\\" in decoded
            or "://" in decoded
            or "?" in decoded
            or "#" in decoded
            or "\x00" in decoded
        ):
            return False
        if any(part in {"", ".", ".."} for part in decoded.split("/")):
            return False
        unquoted = unquote(decoded)
        if unquoted == decoded:
            return True
        decoded = unquoted
    return False


def _parse_summary(text: str) -> _Summary:
    raw_groups: list[tuple[str, list[_Link]]] = []
    for line in text.splitlines():
        heading = _GROUP_HEADING.match(line)
        if heading is not None:
            raw_groups.append((heading.group(1).strip(), []))
            continue
        if not raw_groups:
            continue
        link = _LIST_LINK.match(line)
        if link is None:
            continue
        title = link.group(1).strip()
        path = link.group(2).strip()
        if not _is_candidate_path(path):
            continue
        raw_groups[-1][1].append(_Link(title=title, path=path))
    groups = tuple(
        _Group(title=title, pages=tuple(pages)) for title, pages in raw_groups if pages
    )
    by_path = {page.path: page.title for group in groups for page in group.pages}
    return _Summary(groups=groups, by_path=by_path)


def _parse_page(text: str, fallback_title: str) -> _Page:
    description = ""
    body = text
    match = _FRONT_MATTER.match(text)
    if match is not None:
        try:
            metadata = yaml.safe_load(match.group(1))
        except yaml.YAMLError:
            metadata = None
        if isinstance(metadata, dict):
            raw_description = metadata.get("description")
            if isinstance(raw_description, str):
                description = raw_description.strip()
        body = text[match.end() :]

    lines = body.splitlines()
    title = fallback_title
    for index, line in enumerate(lines):
        if line.startswith("# "):
            candidate = line[2:].strip()
            if candidate:
                title = candidate
            del lines[index]
            break
    return _Page(
        title=title,
        description=description,
        markdown="\n".join(lines).strip(),
    )


def _url_for(path: str) -> httpx.URL:
    url = httpx.URL(RAW_BASE_URL + path)
    if (
        url.scheme != "https"
        or url.host != "raw.githubusercontent.com"
        or not url.path.startswith(_RAW_PATH_PREFIX)
    ):
        raise _FetchError("url left the constants")
    return url


async def _fetch_raw(path: str, transport: httpx.AsyncBaseTransport | None) -> str:
    url = _url_for(path)
    timeout_seconds = REQUEST_TIMEOUT_SECONDS
    timeout = httpx.Timeout(timeout_seconds)
    try:
        async with (
            asyncio.timeout(timeout_seconds),
            httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                timeout=timeout,
            ) as client,
            client.stream("GET", url) as response,
        ):
            if response.status_code != 200:
                raise _FetchError(f"GitHub answered {response.status_code}")
            length_header = response.headers.get("content-length")
            if length_header is not None:
                try:
                    if int(length_header) > MAX_RESPONSE_BYTES:
                        raise _FetchError("response is too large")
                except ValueError:
                    pass
            chunks = bytearray()
            async for chunk in response.aiter_bytes():
                chunks.extend(chunk)
                if len(chunks) > MAX_RESPONSE_BYTES:
                    raise _FetchError("response is too large")
        return chunks.decode("utf-8")
    except (httpx.HTTPError, TimeoutError, UnicodeDecodeError) as exc:
        raise _FetchError(str(exc)) from exc


def create_docs_router(
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    clock: Callable[[], float] = time.time,
) -> APIRouter:
    """Build the Docs menu and page routes with an in-memory five-minute cache."""
    router = APIRouter(prefix="/api/v1")
    summary_cache: _Summary | None = None
    summary_fetched_at = float("-inf")
    page_cache: dict[str, _CachedPage] = {}

    async def load_summary() -> _Summary:
        nonlocal summary_cache, summary_fetched_at
        now = clock()
        if summary_cache is not None and now - summary_fetched_at < CACHE_SECONDS:
            return summary_cache
        try:
            text = await _fetch_raw(SUMMARY_PATH, transport)
            parsed = _parse_summary(text)
            if not parsed.by_path:
                raise _FetchError("summary lists no pages")
        except _FetchError:
            if summary_cache is not None:
                return summary_cache
            raise _unavailable() from None
        summary_cache = parsed
        summary_fetched_at = now
        return parsed

    @router.get("/docs")
    async def get_docs_menu() -> DocsMenu:
        summary = await load_summary()
        return DocsMenu(
            groups=[
                DocGroup(
                    title=group.title,
                    pages=[DocLink(title=page.title, path=page.path) for page in group.pages],
                )
                for group in summary.groups
            ]
        )

    @router.get("/docs/{path:path}")
    async def get_doc_page(path: str) -> DocPage:
        if not _is_candidate_path(path):
            raise _not_found()
        summary = await load_summary()
        fallback_title = summary.by_path.get(path)
        if fallback_title is None:
            raise _not_found()

        now = clock()
        cached = page_cache.get(path)
        if cached is not None and now - cached.fetched_at < CACHE_SECONDS:
            return _document(cached.page, "github", cached.fetched_at)

        try:
            text = await _fetch_raw(path, transport)
            page = _parse_page(text, fallback_title)
        except _FetchError:
            if cached is not None:
                return _document(cached.page, "cache", cached.fetched_at)
            raise _unavailable() from None

        page_cache[path] = _CachedPage(page=page, fetched_at=now)
        return _document(page, "github", now)

    return router


def _document(page: _Page, source: Literal["github", "cache"], fetched_at: float) -> DocPage:
    return DocPage(
        title=page.title,
        description=page.description,
        markdown=page.markdown,
        source=source,
        fetched_at=datetime.fromtimestamp(fetched_at, UTC),
    )
