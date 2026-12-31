import { afterEach, expect, test, vi } from "vitest";

import { ApiError, NETWORK_ERROR_MESSAGE } from "./client";
import { docSlug, getDocPage, getDocsMenu } from "./docs";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("reads the menu from GET /api/v1/docs", async () => {
  const menu = {
    groups: [
      { title: "Start", pages: [{ title: "What is Raksa?", path: "README.md" }] },
    ],
  };
  const fetchMock = vi.fn(async () => jsonResponse(menu));
  vi.stubGlobal("fetch", fetchMock);
  await expect(getDocsMenu()).resolves.toEqual(menu);
  expect(fetchMock).toHaveBeenCalledWith("/api/v1/docs", {
    method: "GET",
    headers: { Accept: "application/json" },
    signal: undefined,
  });
});

test("reads a page and encodes every path segment", async () => {
  const page = {
    title: "Read a verdict",
    description: "What each result means.",
    markdown: "Body",
    source: "github",
    fetched_at: "2026-12-31T14:05:00Z",
  };
  const fetchMock = vi.fn(async () => jsonResponse(page));
  vi.stubGlobal("fetch", fetchMock);
  await expect(getDocPage("learn/read a verdict.md")).resolves.toEqual(page);
  expect(fetchMock).toHaveBeenCalledWith("/api/v1/docs/learn/read%20a%20verdict.md", {
    method: "GET",
    headers: { Accept: "application/json" },
    signal: undefined,
  });
});

test("strips the .md suffix for hash routes", () => {
  expect(docSlug("learn/verdicts.md")).toBe("learn/verdicts");
  expect(docSlug("README.md")).toBe("README");
  expect(docSlug("learn/verdicts")).toBe("learn/verdicts");
});

test("surfaces the API detail and status for a missing page", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => jsonResponse({ detail: "unknown doc page" }, 404)),
  );
  const error = await getDocPage("missing").catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(ApiError);
  expect(error).toMatchObject({
    status: 404,
    message: "unknown doc page",
    retryable: false,
  });
});

test("surfaces the API detail for an unavailable book", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      jsonResponse(
        { detail: "docs are unavailable; read the book at https://example.test" },
        503,
      ),
    ),
  );
  const error = await getDocPage("README").catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(ApiError);
  expect(error).toMatchObject({
    status: 503,
    message: "docs are unavailable; read the book at https://example.test",
    retryable: true,
  });
});

test("reports a network failure with the shared message", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    }),
  );
  const error = await getDocsMenu().catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(ApiError);
  expect(error).toMatchObject({
    status: null,
    message: NETWORK_ERROR_MESSAGE,
    retryable: true,
  });
});

test("reports an unexpected success body", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("not json", { status: 200 })));
  await expect(getDocsMenu()).rejects.toMatchObject({
    name: "ApiError",
    status: 200,
    retryable: false,
  });
});

test("lets an abort through instead of calling it a network failure", async () => {
  const controller = new AbortController();
  controller.abort();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => {
      throw new DOMException("Aborted", "AbortError");
    }),
  );
  await expect(getDocsMenu({ signal: controller.signal })).rejects.toMatchObject({
    name: "AbortError",
  });
});
