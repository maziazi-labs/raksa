// Polls one scan once per second until it ends.
//
// While the scan is `QUEUED` or `RUNNING` the hook asks for it again one
// second after the last answer. It stops when the status is `COMPLETED` or
// `FAILED`, backs off on errors (and honours `Retry-After` on a 429), and
// aborts the request in flight and clears the timer when it unmounts or the
// scan id changes.

import { useEffect, useState } from "react";

import { ApiError, getScan } from "./client";
import type { ScanResponse, ScanStatus } from "./client";

export const POLL_INTERVAL_MS = 1000;
export const MAX_BACKOFF_MS = 30_000;
/** The largest delay `setTimeout` accepts; a larger one fires immediately. */
export const MAX_TIMER_MS = 2_147_483_647;

const TERMINAL_STATUSES: ReadonlySet<ScanStatus> = new Set(["COMPLETED", "FAILED"]);

export function isTerminalStatus(status: ScanStatus): boolean {
  return TERMINAL_STATUSES.has(status);
}

export interface UseScanResult {
  /** The last scan the server sent. Kept during a transient polling error. */
  scan: ScanResponse | null;
  /** Text the user can act on: a 429 wait or a network failure. */
  error: string | null;
  /** HTTP status of the last error, or `null` for a network/parse error. */
  errorStatus: number | null;
  /** Raw `detail` from the API error body, when there was one. */
  errorDetail: string | null;
  /** Wait time from the `Retry-After` header, when the API sent one. */
  errorWaitSeconds: number | null;
}

/** Delay after `failures` consecutive failures, before a retry. */
export function backoffMs(failures: number): number {
  return Math.min(POLL_INTERVAL_MS * 2 ** (failures - 1), MAX_BACKOFF_MS);
}

function retryDelay(caught: unknown, failures: number): number | null {
  if (!(caught instanceof ApiError)) return backoffMs(failures);
  if (!caught.retryable) return null;
  if (caught.retryAfterSeconds !== null) {
    // Never retry sooner than the interval, even if the server says 0, and
    // never schedule above the largest timer delay, which would fire at once.
    const wait = caught.retryAfterSeconds * 1000;
    return Math.min(Math.max(wait, POLL_INTERVAL_MS), MAX_TIMER_MS);
  }
  return backoffMs(failures);
}

export function useScan(
  scanId: string | null | undefined,
  retryKey = 0,
): UseScanResult {
  const [scan, setScan] = useState<ScanResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [errorDetail, setErrorDetail] = useState<string | null>(null);
  const [errorWaitSeconds, setErrorWaitSeconds] = useState<number | null>(null);

  useEffect(() => {
    setScan(null);
    setError(null);
    setErrorStatus(null);
    setErrorDetail(null);
    setErrorWaitSeconds(null);
    if (!scanId) return;

    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let failures = 0;

    const schedule = (delay: number) => {
      timer = setTimeout(() => {
        void poll();
      }, delay);
    };

    const poll = async () => {
      try {
        const next = await getScan(scanId, { signal: controller.signal });
        if (controller.signal.aborted) return;
        failures = 0;
        setScan(next);
        setError(null);
        setErrorStatus(null);
        setErrorDetail(null);
        setErrorWaitSeconds(null);
        if (!isTerminalStatus(next.status)) {
          schedule(POLL_INTERVAL_MS);
        }
      } catch (caught) {
        if (controller.signal.aborted) return;
        failures += 1;
        const api = caught instanceof ApiError ? caught : null;
        setError(caught instanceof Error ? caught.message : String(caught));
        setErrorStatus(api?.status ?? null);
        setErrorDetail(api?.detail ?? null);
        setErrorWaitSeconds(api?.retryAfterSeconds ?? null);
        const delay = retryDelay(caught, failures);
        if (delay !== null) schedule(delay);
      }
    };

    void poll();

    return () => {
      controller.abort();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [scanId, retryKey]);

  return { scan, error, errorStatus, errorDetail, errorWaitSeconds };
}
