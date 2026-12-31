import { afterEach, expect, test, vi } from "vitest";

import {
  ApiError,
  NETWORK_ERROR_MESSAGE,
  getScan,
  isRetryableStatus,
  parseRetryAfter,
  retryAfterText,
  startScan,
} from "./client";
import type { ScanResponse } from "./schema";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

const SCAN: ScanResponse = {
  scan_id: "scan-1",
  status: "QUEUED",
  stages: [],
};

afterEach(() => {
  vi.unstubAllGlobals();
});

test("parseRetryAfter reads seconds, an HTTP date and garbage", () => {
  expect(parseRetryAfter("7")).toBe(7);
  expect(parseRetryAfter(" 0 ")).toBe(0);
  expect(parseRetryAfter(null)).toBeNull();
  expect(parseRetryAfter("")).toBeNull();
  expect(parseRetryAfter("soon")).toBeNull();
  expect(parseRetryAfter("99999999999999999999")).toBeNull();

  const now = Date.parse("2026-12-25T10:00:00Z");
  expect(parseRetryAfter("Fri, 25 Dec 2026 10:00:05 GMT", now)).toBe(5);
  expect(parseRetryAfter("Fri, 25 Dec 2026 09:59:59 GMT", now)).toBe(0);
});

test("isRetryableStatus retries 429 and 5xx only", () => {
  expect(isRetryableStatus(429)).toBe(true);
  expect(isRetryableStatus(500)).toBe(true);
  expect(isRetryableStatus(503)).toBe(true);
  expect(isRetryableStatus(400)).toBe(false);
  expect(isRetryableStatus(404)).toBe(false);
});

test("startScan posts the body and returns the created scan", async () => {
  const fetch = vi.fn(async () => jsonResponse(SCAN, 202));
  vi.stubGlobal("fetch", fetch);

  const result = await startScan({ fixture_id: "idor-invoice" });

  expect(result).toEqual(SCAN);
  expect(fetch).toHaveBeenCalledTimes(1);
  const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
  expect(url).toBe("/api/v1/scans");
  expect(init.method).toBe("POST");
  expect(JSON.parse(String(init.body))).toEqual({ fixture_id: "idor-invoice" });
});

test("getScan encodes the id and returns the scan", async () => {
  const fetch = vi.fn(async () => jsonResponse({ ...SCAN, status: "RUNNING" }));
  vi.stubGlobal("fetch", fetch);

  const result = await getScan("a/b");

  expect(result.status).toBe("RUNNING");
  const [url] = fetch.mock.calls[0] as unknown as [string];
  expect(url).toBe("/api/v1/scans/a%2Fb");
});

test("a 429 carries the waiting time from Retry-After", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => jsonResponse({ detail: "slow down" }, 429, { "Retry-After": "7" })),
  );

  const error = await getScan("scan-1").catch((caught: unknown) => caught);

  expect(error).toBeInstanceOf(ApiError);
  const apiError = error as ApiError;
  expect(apiError.status).toBe(429);
  expect(apiError.retryAfterSeconds).toBe(7);
  expect(apiError.retryable).toBe(true);
  expect(apiError.detail).toBe("slow down");
  expect(apiError.message).toBe("Too many requests. Try again in 7 seconds.");
});

test("a 429 keeps fallback.check from the API body", async () => {
  const check =
    'uvx --from "git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa check .';
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      jsonResponse(
        {
          detail: "the daily scan budget is used up; try again later",
          fallback: { check, gate: "uvx --from ... raksa gate ." },
        },
        429,
        { "Retry-After": "5" },
      ),
    ),
  );

  const error = (await startScan({ fixture_id: "idor-invoice" }).catch(
    (caught: unknown) => caught,
  )) as ApiError;

  expect(error.status).toBe(429);
  expect(error.detail).toBe("the daily scan budget is used up; try again later");
  expect(error.fallback?.check).toBe(check);
  expect(error.fallback?.gate).toBe("uvx --from ... raksa gate .");
  expect(retryAfterText(5)).toBe("Try again in 5 seconds.");
  expect(retryAfterText(1)).toBe("Try again in 1 second.");
});

test("a malformed or empty fallback is ignored", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      jsonResponse({ detail: "slow down", fallback: { check: "  " } }, 429),
    ),
  );

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;
  expect(error.fallback).toBeNull();
});

test("a 429 without Retry-After still says what to do", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ detail: "slow down" }, 429)));

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;

  expect(error.message).toBe("Too many requests. Try again later.");
  expect(error.retryAfterSeconds).toBeNull();
  expect(error.retryable).toBe(true);
});

test("a 429 with one second uses the singular", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => jsonResponse({ detail: "slow down" }, 429, { "Retry-After": "1" })),
  );

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;

  expect(error.message).toBe("Too many requests. Try again in 1 second.");
});

test("a 503 with Retry-After reports the wait as well", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      jsonResponse({ detail: "too many scans are waiting" }, 503, { "Retry-After": "5" }),
    ),
  );

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;

  expect(error.message).toBe("The service is busy. Try again in 5 seconds.");
  expect(error.retryable).toBe(true);
});

test("a 404 is an error the user can read and is not retried", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ detail: "unknown scan" }, 404)));

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;

  expect(error.status).toBe(404);
  expect(error.retryable).toBe(false);
  expect(error.message).toBe("unknown scan");
});

test("a non-JSON error detail still produces a readable message", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response("<html>bad gateway</html>", {
          status: 502,
          headers: { "Content-Type": "text/html" },
        }),
    ),
  );

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;

  expect(error.message).toBe("The server could not complete the request. Try again in a moment.");
  expect(error.retryable).toBe(true);
});

test("a validation error detail list is joined into text", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      jsonResponse(
        { detail: [{ loc: ["body"], msg: "too large", type: "value_error" }] },
        422,
      ),
    ),
  );

  const error = (await startScan({ fixture_id: "x" }).catch((caught: unknown) => caught)) as ApiError;

  expect(error.status).toBe(422);
  expect(error.retryable).toBe(false);
  expect(error.message).toBe("too large");
});

test("a network failure becomes text the user can act on", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    }),
  );

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;

  expect(error).toBeInstanceOf(ApiError);
  expect(error.status).toBeNull();
  expect(error.retryable).toBe(true);
  expect(error.message).toBe(NETWORK_ERROR_MESSAGE);
});

test("an aborted request is not reported as a network failure", async () => {
  const controller = new AbortController();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => {
      controller.abort();
      throw new DOMException("The operation was aborted.", "AbortError");
    }),
  );

  const error = await getScan("scan-1", { signal: controller.signal }).catch(
    (caught: unknown) => caught,
  );

  expect(error).not.toBeInstanceOf(ApiError);
  expect((error as Error).name).toBe("AbortError");
});

test("a 200 that is not JSON is an honest error", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response("<!doctype html>", { status: 200 })),
  );

  const error = (await getScan("scan-1").catch((caught: unknown) => caught)) as ApiError;

  expect(error.message).toBe(
    "The Raksa API returned an unexpected response. Reload the page and try again.",
  );
  expect(error.retryable).toBe(false);
});
