import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { NETWORK_ERROR_MESSAGE } from "./client";
import type { ScanResponse } from "./schema";
import {
  MAX_BACKOFF_MS,
  MAX_TIMER_MS,
  POLL_INTERVAL_MS,
  backoffMs,
  isTerminalStatus,
  useScan,
} from "./useScan";

interface Reply {
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
  /** Reject like `fetch` does */
  error?: Error;
  /** Never answer until the request is aborted */
  hang?: boolean;
}

interface RecordedRequest {
  url: string;
  init: RequestInit;
}

function scan(status: ScanResponse["status"]): ScanResponse {
  return { scan_id: "scan-1", status, stages: [] };
}

function fakeServer(handler: (request: RecordedRequest, index: number) => Reply) {
  const requests: RecordedRequest[] = [];
  const fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const request: RecordedRequest = { url: String(input), init: init ?? {} };
    requests.push(request);
    const reply = handler(request, requests.length - 1);
    if (reply.hang) {
      return new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal;
        const abort = () =>
          reject(new DOMException("The operation was aborted.", "AbortError"));
        if (!signal) return;
        if (signal.aborted) {
          abort();
          return;
        }
        signal.addEventListener("abort", abort, { once: true });
      });
    }
    if (reply.error) return Promise.reject(reply.error);
    return Promise.resolve(
      new Response(JSON.stringify(reply.body ?? null), {
        status: reply.status ?? 200,
        headers: { "Content-Type": "application/json", ...reply.headers },
      }),
    );
  });
  vi.stubGlobal("fetch", fetch);
  return { requests, fetch };
}

/** Let pending microtasks run and advance fake timers by `ms`. */
async function advance(ms = 0): Promise<void> {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("isTerminalStatus ends on COMPLETED and FAILED only", () => {
  expect(isTerminalStatus("QUEUED")).toBe(false);
  expect(isTerminalStatus("RUNNING")).toBe(false);
  expect(isTerminalStatus("COMPLETED")).toBe(true);
  expect(isTerminalStatus("FAILED")).toBe(true);
});

test("backoffMs doubles from one second and is capped", () => {
  expect(backoffMs(1)).toBe(POLL_INTERVAL_MS);
  expect(backoffMs(2)).toBe(2000);
  expect(backoffMs(3)).toBe(4000);
  expect(backoffMs(50)).toBe(MAX_BACKOFF_MS);
});

test("polls every second while the scan runs and stops when it ends", async () => {
  const statuses: ScanResponse["status"][] = ["QUEUED", "RUNNING", "COMPLETED"];
  const server = fakeServer((_request, index) => ({
    body: scan(statuses[Math.min(index, statuses.length - 1)] ?? "COMPLETED"),
  }));

  const { result, unmount } = renderHook(() => useScan("scan-1"));

  await advance();
  expect(server.requests).toHaveLength(1);
  expect(server.requests[0]?.url).toBe("/api/v1/scans/scan-1");
  expect(result.current.scan?.status).toBe("QUEUED");
  expect(result.current.error).toBeNull();

  await advance(POLL_INTERVAL_MS - 1);
  expect(server.requests).toHaveLength(1);

  await advance(1);
  expect(server.requests).toHaveLength(2);
  expect(result.current.scan?.status).toBe("RUNNING");

  await advance(POLL_INTERVAL_MS);
  expect(server.requests).toHaveLength(3);
  expect(result.current.scan?.status).toBe("COMPLETED");
  expect(result.current.error).toBeNull();

  // The scan is over: no further requests, however long we wait.
  await advance(10 * POLL_INTERVAL_MS);
  expect(server.requests).toHaveLength(3);

  unmount();
});

test("stops polling when a scan ends as FAILED", async () => {
  const server = fakeServer(() => ({ body: scan("FAILED") }));

  const { result, unmount } = renderHook(() => useScan("scan-1"));

  await advance();
  expect(result.current.scan?.status).toBe("FAILED");

  await advance(10 * POLL_INTERVAL_MS);
  expect(server.requests).toHaveLength(1);

  unmount();
});

test("never schedules a Retry-After above the largest timer delay", async () => {
  const server = fakeServer((_request, index) =>
    index === 0
      ? { status: 429, body: { detail: "slow down" }, headers: { "Retry-After": "999999999" } }
      : { body: scan("COMPLETED") },
  );

  const { result, unmount } = renderHook(() => useScan("scan-1"));

  await advance();
  expect(server.requests).toHaveLength(1);
  expect(result.current.error).toBe("Too many requests. Try again in 999999999 seconds.");

  // setTimeout fires at once above 2^31-1 ms; the clamp keeps the timer waiting.
  await advance(MAX_TIMER_MS - 1);
  expect(server.requests).toHaveLength(1);
  await advance(1);
  expect(server.requests).toHaveLength(2);
  expect(result.current.scan?.status).toBe("COMPLETED");

  unmount();
});

test("a 429 shows the waiting time and waits that long before polling again", async () => {
  const server = fakeServer((_request, index) =>
    index === 0
      ? { status: 429, body: { detail: "slow down" }, headers: { "Retry-After": "5" } }
      : { body: scan("COMPLETED") },
  );

  const { result } = renderHook(() => useScan("scan-1"));

  await advance();
  expect(server.requests).toHaveLength(1);
  expect(result.current.error).toBe("Too many requests. Try again in 5 seconds.");
  expect(result.current.errorDetail).toBe("slow down");
  expect(result.current.errorWaitSeconds).toBe(5);

  await advance(4999);
  expect(server.requests).toHaveLength(1);

  await advance(1);
  expect(server.requests).toHaveLength(2);
  expect(result.current.error).toBeNull();
  expect(result.current.scan?.status).toBe("COMPLETED");
});

test("consecutive errors back off and a success resets the delay", async () => {
  const replies: Reply[] = [
    { error: new TypeError("Failed to fetch") },
    { error: new TypeError("Failed to fetch") },
    { status: 500, body: { detail: "boom" } },
    { body: scan("RUNNING") },
    { error: new TypeError("Failed to fetch") },
    { body: scan("COMPLETED") },
  ];
  const server = fakeServer((_request, index) => replies[index] ?? { body: scan("COMPLETED") });

  const { result } = renderHook(() => useScan("scan-1"));

  // First failure: retry after 1 second.
  await advance();
  expect(server.requests).toHaveLength(1);
  expect(result.current.error).toBe(NETWORK_ERROR_MESSAGE);
  await advance(999);
  expect(server.requests).toHaveLength(1);
  await advance(1);
  expect(server.requests).toHaveLength(2);

  // Second failure: retry after 2 seconds.
  expect(result.current.error).toBe(NETWORK_ERROR_MESSAGE);
  await advance(1999);
  expect(server.requests).toHaveLength(2);
  await advance(1);
  expect(server.requests).toHaveLength(3);

  // Third failure (a 500 with a detail): retry after 4 seconds.
  expect(result.current.error).toBe("boom");
  await advance(3999);
  expect(server.requests).toHaveLength(3);
  await advance(1);
  expect(server.requests).toHaveLength(4);

  // Success: error clears and the interval is back to one second.
  expect(result.current.scan?.status).toBe("RUNNING");
  expect(result.current.error).toBeNull();
  await advance(999);
  expect(server.requests).toHaveLength(4);
  await advance(1);
  expect(server.requests).toHaveLength(5);

  // A new failure after the success starts at 1 second again.
  expect(result.current.error).toBe(NETWORK_ERROR_MESSAGE);
  await advance(999);
  expect(server.requests).toHaveLength(5);
  await advance(1);
  expect(server.requests).toHaveLength(6);
  expect(result.current.scan?.status).toBe("COMPLETED");
});

test("a non-retryable 404 shows the error and stops polling", async () => {
  const server = fakeServer(() => ({ status: 404, body: { detail: "unknown scan" } }));

  const { result } = renderHook(() => useScan("scan-1"));

  await advance();
  expect(result.current.error).toBe("unknown scan");

  await advance(10 * POLL_INTERVAL_MS);
  expect(server.requests).toHaveLength(1);
});

test("unmount aborts the request in flight and stops polling", async () => {
  const server = fakeServer(() => ({ hang: true }));

  const { unmount } = renderHook(() => useScan("scan-1"));
  await advance();
  expect(server.requests).toHaveLength(1);
  const signal = server.requests[0]?.init.signal;
  expect(signal?.aborted).toBe(false);

  unmount();

  expect(signal?.aborted).toBe(true);
  await advance(10 * POLL_INTERVAL_MS);
  expect(server.requests).toHaveLength(1);
});

test("unmount between polls clears the scheduled request", async () => {
  const server = fakeServer(() => ({ body: scan("RUNNING") }));

  const { result, unmount } = renderHook(() => useScan("scan-1"));
  await advance();
  expect(server.requests).toHaveLength(1);
  expect(result.current.scan?.status).toBe("RUNNING");

  unmount();

  await advance(10 * POLL_INTERVAL_MS);
  expect(server.requests).toHaveLength(1);
});

test("no scan id means no requests", async () => {
  const server = fakeServer(() => ({ body: scan("QUEUED") }));

  const { result, unmount } = renderHook(() => useScan(null));
  await advance(10 * POLL_INTERVAL_MS);

  expect(server.requests).toHaveLength(0);
  expect(result.current.scan).toBeNull();
  expect(result.current.error).toBeNull();

  unmount();
});

test("a new scan id aborts the old poll and starts over", async () => {
  const server = fakeServer((request) =>
    request.url.endsWith("/scan-1") ? { hang: true } : { body: scan("COMPLETED") },
  );

  const { result, rerender, unmount } = renderHook(({ id }: { id: string }) => useScan(id), {
    initialProps: { id: "scan-1" },
  });
  await advance();
  expect(server.requests).toHaveLength(1);
  const firstSignal = server.requests[0]?.init.signal;

  rerender({ id: "scan-2" });
  expect(firstSignal?.aborted).toBe(true);

  await advance();
  expect(server.requests).toHaveLength(2);
  expect(server.requests[1]?.url).toBe("/api/v1/scans/scan-2");
  expect(result.current.scan?.status).toBe("COMPLETED");

  unmount();
});
