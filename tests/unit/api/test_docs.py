"""Tests for the read-only Docs routes backed by the `gitbook` branch."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Final

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api import docs as docs_module
from api.docs import (
    BOOK_URL,
    CACHE_SECONDS,
    MAX_RESPONSE_BYTES,
    RAW_BASE_URL,
    create_docs_router,
)
from api.limits import DemoLimitsMiddleware, LimitsConfig

SUMMARY: Final = """# Summary

## Start

* [What is Raksa?](README.md)
* [Try the demo](start/try.md)

## Guides

* [Prove a leak](guides/gate.md)
"""

README: Final = """---
description: A security check for apps built with Python and FastAPI.
---

# What is Raksa?

Raksa finds out whether your app gives away data it should protect.
"""

TRY: Final = """---
description: See a leak and a fix in your browser.
---

# Try the demo

Open the demo.
"""

GATE: Final = """---
description: Attack a copy of your app and test the fix.
---

# Prove a leak with the gate

Run the gate.
"""

BASE_PAGES: Final[dict[str, str]] = {
    "SUMMARY.md": SUMMARY,
    "README.md": README,
    "start/try.md": TRY,
    "guides/gate.md": GATE,
}


class FakeClock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeGitHub:
    """A raw.githubusercontent.com stand-in with switchable failure modes."""

    def __init__(self, pages: dict[str, str] | None = None, *, mode: str = "ok") -> None:
        self.pages = dict(BASE_PAGES if pages is None else pages)
        self.mode = mode
        self.calls: list[str] = []

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    async def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.host != "raw.githubusercontent.com":
            raise AssertionError(f"unexpected host: {request.url}")
        prefix = "/maziazi-labs/raksa/gitbook/"
        if not request.url.path.startswith(prefix):
            raise AssertionError(f"unexpected path: {request.url}")
        path = request.url.path[len(prefix) :]
        self.calls.append(path)

        page_request = path != "SUMMARY.md"
        if self.mode == "offline":
            raise httpx.ConnectError("offline", request=request)
        if page_request:
            if self.mode == "timeout":
                raise httpx.ReadTimeout("timed out", request=request)
            if self.mode == "hanging":
                await asyncio.sleep(10)
            if self.mode == "redirect":
                return httpx.Response(
                    302, headers={"Location": "https://evil.example/" + path}
                )
            if self.mode in {"404", "500"}:
                return httpx.Response(int(self.mode))
            if self.mode == "too_large":
                return httpx.Response(200, content=b"x" * (MAX_RESPONSE_BYTES + 1))
            if self.mode == "chunked_too_large":
                return httpx.Response(200, stream=OversizedStream())

        if path not in self.pages:
            return httpx.Response(404)
        return httpx.Response(200, content=self.pages[path].encode("utf-8"))


class OversizedStream(httpx.AsyncByteStream):
    """A stream with no Content-Length that crosses the size limit."""

    async def __aiter__(self):
        chunk = b"x" * (MAX_RESPONSE_BYTES // 2 + 1)
        for _ in range(3):
            yield chunk


def _app(github: FakeGitHub, clock: FakeClock | None = None) -> TestClient:
    app = FastAPI()
    app.include_router(
        create_docs_router(
            transport=github.transport,
            clock=clock or FakeClock(),
        )
    )
    return TestClient(app)


def test_menu_groups_follow_summary_order() -> None:
    github = FakeGitHub()
    with _app(github) as client:
        response = client.get("/api/v1/docs")

    assert response.status_code == 200
    assert response.json() == {
        "groups": [
            {
                "title": "Start",
                "pages": [
                    {"title": "What is Raksa?", "path": "README.md"},
                    {"title": "Try the demo", "path": "start/try.md"},
                ],
            },
            {
                "title": "Guides",
                "pages": [{"title": "Prove a leak", "path": "guides/gate.md"}],
            },
        ]
    }
    assert RAW_BASE_URL == "https://raw.githubusercontent.com/maziazi-labs/raksa/gitbook/"


def test_page_returns_title_description_markdown_and_source() -> None:
    clock = FakeClock()
    github = FakeGitHub()
    with _app(github, clock) as client:
        response = client.get("/api/v1/docs/README.md")

    assert response.status_code == 200
    body = response.json()
    assert body["title"] == "What is Raksa?"
    assert body["description"] == "A security check for apps built with Python and FastAPI."
    assert body["markdown"] == (
        "Raksa finds out whether your app gives away data it should protect."
    )
    assert body["source"] == "github"
    assert datetime.fromisoformat(body["fetched_at"]) == datetime.fromtimestamp(clock.now, UTC)
    assert github.calls == ["SUMMARY.md", "README.md"]


def test_a_fresh_cache_is_reused_without_another_github_request() -> None:
    clock = FakeClock()
    github = FakeGitHub()
    with _app(github, clock) as client:
        first = client.get("/api/v1/docs/start/try.md")
        clock.advance(CACHE_SECONDS - 1)
        second = client.get("/api/v1/docs/start/try.md")

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()["source"] == "github"
    assert second.json()["fetched_at"] == first.json()["fetched_at"]
    assert github.calls == ["SUMMARY.md", "start/try.md"]


@pytest.mark.parametrize("mode", ["timeout", "404", "500", "too_large", "redirect"])
def test_a_github_page_failure_serves_the_saved_copy_and_says_so(mode: str) -> None:
    clock = FakeClock()
    github = FakeGitHub()
    with _app(github, clock) as client:
        first = client.get("/api/v1/docs/README.md")
        assert first.status_code == 200
        fetched_at = first.json()["fetched_at"]

        clock.advance(CACHE_SECONDS + 1)
        github.mode = mode
        response = client.get("/api/v1/docs/README.md")

    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "cache"
    assert body["fetched_at"] == fetched_at
    assert body["markdown"] == (
        "Raksa finds out whether your app gives away data it should protect."
    )
    assert github.calls == ["SUMMARY.md", "README.md", "SUMMARY.md", "README.md"]


@pytest.mark.parametrize("mode", ["timeout", "404", "500", "too_large", "redirect"])
def test_a_github_page_failure_with_no_copy_answers_503_with_the_book_address(
    mode: str,
) -> None:
    github = FakeGitHub(mode=mode)
    with _app(github) as client:
        response = client.get("/api/v1/docs/README.md")

    assert response.status_code == 503
    assert BOOK_URL in response.json()["detail"]


def test_a_hanging_github_request_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docs_module, "REQUEST_TIMEOUT_SECONDS", 0.05)
    github = FakeGitHub(mode="hanging")
    with _app(github) as client:
        response = client.get("/api/v1/docs/README.md")

    assert response.status_code == 503
    assert BOOK_URL in response.json()["detail"]


def test_a_streamed_page_over_the_size_limit_is_rejected() -> None:
    github = FakeGitHub(mode="chunked_too_large")
    with _app(github) as client:
        response = client.get("/api/v1/docs/README.md")

    assert response.status_code == 503
    assert BOOK_URL in response.json()["detail"]
    assert github.calls == ["SUMMARY.md", "README.md"]


def test_no_network_serves_a_previously_read_page_from_cache_and_503_otherwise() -> None:
    clock = FakeClock()
    github = FakeGitHub()
    with _app(github, clock) as client:
        assert client.get("/api/v1/docs/README.md").status_code == 200
        clock.advance(CACHE_SECONDS + 1)
        github.mode = "offline"

        cached = client.get("/api/v1/docs/README.md")
        other = client.get("/api/v1/docs/start/try.md")
        menu = client.get("/api/v1/docs")

    assert cached.status_code == 200
    assert cached.json()["source"] == "cache"
    assert other.status_code == 503
    assert BOOK_URL in other.json()["detail"]
    assert menu.status_code == 200
    assert len(menu.json()["groups"]) == 2


def test_no_network_with_no_copy_answers_503_with_the_book_address() -> None:
    github = FakeGitHub(mode="offline")
    with _app(github) as client:
        page = client.get("/api/v1/docs/README.md")
        menu = client.get("/api/v1/docs")

    assert page.status_code == 503
    assert BOOK_URL in page.json()["detail"]
    assert menu.status_code == 503
    assert BOOK_URL in menu.json()["detail"]


def test_unsafe_or_unlisted_paths_answer_404_without_a_request() -> None:
    github = FakeGitHub()
    with _app(github) as client:
        for url in (
            "/api/v1/docs/../main/README.md",
            "/api/v1/docs/..%2fmain%2fREADME.md",
            "/api/v1/docs/%2e%2e%2fmain%2fREADME.md",
            "/api/v1/docs/https://example.com/README.md",
            "/api/v1/docs/README.md%00",
        ):
            response = client.get(url)
            assert response.status_code == 404, url
            assert github.calls == [], url

        assert client.get("/api/v1/docs").status_code == 200
        github.calls.clear()
        for path in ("../main/README.md", "https://example.com/README.md", "missing.md"):
            response = client.get(f"/api/v1/docs/{path}")
            assert response.status_code == 404, path
            assert github.calls == [], path


def test_a_page_added_to_summary_appears_in_menu_and_by_its_path() -> None:
    clock = FakeClock()
    github = FakeGitHub()
    with _app(github, clock) as client:
        assert client.get("/api/v1/docs/README.md").status_code == 200

        clock.advance(CACHE_SECONDS + 1)
        github.pages["SUMMARY.md"] = (
            "# Summary\n\n## Start\n\n* [What is Raksa?](README.md)\n"
            "* [New page](guides/new.md)\n"
        )
        github.pages["guides/new.md"] = (
            "---\ndescription: Fresh from GitBook.\n---\n\n# New page\n\nNew body.\n"
        )

        menu = client.get("/api/v1/docs")
        page = client.get("/api/v1/docs/guides/new.md")

    assert menu.status_code == 200
    assert menu.json()["groups"] == [
        {
            "title": "Start",
            "pages": [
                {"title": "What is Raksa?", "path": "README.md"},
                {"title": "New page", "path": "guides/new.md"},
            ],
        }
    ]
    assert page.status_code == 200
    assert page.json()["title"] == "New page"
    assert page.json()["description"] == "Fresh from GitBook."
    assert page.json()["markdown"] == "New body."


def test_a_page_removed_from_summary_disappears_from_menu_and_answers_404() -> None:
    clock = FakeClock()
    github = FakeGitHub()
    with _app(github, clock) as client:
        assert client.get("/api/v1/docs/README.md").status_code == 200

        clock.advance(CACHE_SECONDS + 1)
        github.pages["SUMMARY.md"] = (
            "# Summary\n\n## Start\n\n* [Try the demo](start/try.md)\n"
        )

        menu = client.get("/api/v1/docs")
        removed = client.get("/api/v1/docs/README.md")
        still_there = client.get("/api/v1/docs/start/try.md")

    assert menu.json()["groups"] == [
        {"title": "Start", "pages": [{"title": "Try the demo", "path": "start/try.md"}]}
    ]
    assert removed.status_code == 404
    assert still_there.status_code == 200


def test_docs_requests_do_not_use_the_scan_limits() -> None:
    github = FakeGitHub()
    app = FastAPI()
    app.add_middleware(
        DemoLimitsMiddleware,
        config=LimitsConfig(
            custom_scans_per_hour=1,
            fixture_scans_per_hour=1,
            daily_custom_budget=1,
            daily_fixture_budget=1,
        ),
    )
    app.include_router(create_docs_router(transport=github.transport, clock=FakeClock()))
    with TestClient(app) as client:
        responses = [client.get("/api/v1/docs/README.md") for _ in range(3)]

    assert [response.status_code for response in responses] == [200, 200, 200]
    assert github.calls == ["SUMMARY.md", "README.md"]
