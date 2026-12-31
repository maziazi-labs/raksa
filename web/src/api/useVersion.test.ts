import { renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { NETWORK_ERROR_MESSAGE } from "./client";
import { HEALTH_URL, README_URL, useVersion } from "./useVersion";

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

test("reads the version from /api/v1/health and builds the v-prefixed tag", async () => {
  const fetch = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) =>
      jsonResponse({ status: "ok", version: "1.2.3" }),
  );
  vi.stubGlobal("fetch", fetch);

  const { result } = renderHook(() => useVersion());
  expect(result.current.tag).toBeNull();
  expect(result.current.error).toBeNull();

  await waitFor(() => expect(result.current.tag).toBe("v1.2.3"));
  expect(fetch).toHaveBeenCalledTimes(1);
  const [url, init] = fetch.mock.calls[0] ?? [];
  expect(url).toBe(HEALTH_URL);
  expect(HEALTH_URL).toBe("/api/v1/health");
  expect(init?.method).toBe("GET");
  expect(result.current.version).toBe("1.2.3");
  expect(result.current.error).toBeNull();
  expect(result.current.readmeUrl).toBe(README_URL);
});

test("hides the tag and exposes the README link when the request fails", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => jsonResponse({ detail: "unavailable" }, 503)),
  );

  const { result } = renderHook(() => useVersion());

  await waitFor(() => expect(result.current.error).not.toBeNull());
  expect(result.current.version).toBeNull();
  expect(result.current.tag).toBeNull();
  expect(result.current.readmeUrl).toBe(README_URL);
  expect(result.current.error).toContain("503");
});

test("reports a network failure with a user-facing message", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => {
      throw new TypeError("failed to fetch");
    }),
  );

  const { result } = renderHook(() => useVersion());

  await waitFor(() => expect(result.current.error).toBe(NETWORK_ERROR_MESSAGE));
  expect(result.current.tag).toBeNull();
  expect(result.current.readmeUrl).toBe(README_URL);
});

test("treats a response without a usable version as a failure", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ status: "ok" })));

  const { result } = renderHook(() => useVersion());

  await waitFor(() => expect(result.current.error).not.toBeNull());
  expect(result.current.tag).toBeNull();
  expect(result.current.version).toBeNull();
});
