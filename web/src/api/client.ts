// The one place the dashboard talks to the Raksa API.
//
// Every request goes through `request`, which turns a non-2xx response into an
// `ApiError` whose message is already fit to show to the user. A 429 carries
// the `Retry-After` wait, and a network failure says what the user can do.
// Types come from `schema.ts`, which is generated from the server's OpenAPI
// schema; nothing here is a hand-written copy.

import type { ScanRequest, ScanResponse } from "./schema";

export type { ScanRequest, ScanResponse } from "./schema";
export type ScanStatus = ScanResponse["status"];

export const API_BASE = "/api/v1";

export const NETWORK_ERROR_MESSAGE =
  "Cannot reach the Raksa API. Check your connection and try again.";

/** HTTP statuses and errors worth retrying. 429 and every 5xx back off. */
export function isRetryableStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

/** Local commands the API sends with a rejection, pinned to its version. */
export interface CliFallback {
  check?: string;
  gate?: string;
}

export interface ApiErrorOptions {
  /** The HTTP status, or `null` when the request never got a response. */
  status?: number | null;
  /** Seconds to wait, from the `Retry-After` header. */
  retryAfterSeconds?: number | null;
  /** Whether polling should retry. Defaults to `isRetryableStatus(status)`. */
  retryable?: boolean;
  /** The raw `detail` from the API body, when there was one. */
  detail?: string | null;
  /** The `fallback` from the API body, when it held valid commands. */
  fallback?: CliFallback | null;
}

export class ApiError extends Error {
  readonly status: number | null;
  readonly retryAfterSeconds: number | null;
  readonly retryable: boolean;
  readonly detail: string | null;
  readonly fallback: CliFallback | null;

  constructor(message: string, options: ApiErrorOptions = {}) {
    super(message);
    this.name = "ApiError";
    this.status = options.status ?? null;
    this.retryAfterSeconds = options.retryAfterSeconds ?? null;
    this.detail = options.detail ?? null;
    this.fallback = options.fallback ?? null;
    this.retryable =
      options.retryable ??
      (this.status !== null ? isRetryableStatus(this.status) : true);
  }
}

export interface RequestOptions {
  signal?: AbortSignal;
}

function isAbortError(error: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  return error instanceof Error && error.name === "AbortError";
}

/** Parse `Retry-After`: either delay-seconds or an HTTP date. */
export function parseRetryAfter(
  value: string | null,
  now: number = Date.now(),
): number | null {
  if (value === null) return null;
  const trimmed = value.trim();
  if (trimmed === "") return null;
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) ? seconds : null;
  }
  const date = Date.parse(trimmed);
  if (Number.isNaN(date)) return null;
  return Math.max(0, Math.ceil((date - now) / 1000));
}

/** Human wait time from `Retry-After`, for a notice body. */
export function retryAfterText(seconds: number): string {
  return seconds === 1 ? "Try again in 1 second." : `Try again in ${seconds} seconds.`;
}

function secondsText(seconds: number): string {
  return seconds === 1 ? "1 second" : `${seconds} seconds`;
}

function messageFor(
  status: number,
  retryAfterSeconds: number | null,
  detail: string | null,
): string {
  if (status === 429) {
    return retryAfterSeconds === null
      ? "Too many requests. Try again later."
      : `Too many requests. Try again in ${secondsText(retryAfterSeconds)}.`;
  }
  if (status === 503 && retryAfterSeconds !== null) {
    return `The service is busy. Try again in ${secondsText(retryAfterSeconds)}.`;
  }
  if (detail !== null) return detail;
  if (status >= 500) {
    return "The server could not complete the request. Try again in a moment.";
  }
  return `The request failed with status ${status}.`;
}

interface ErrorBody {
  detail: string | null;
  fallback: CliFallback | null;
}

/** `api/limits.py` sends `{detail, fallback: {check, gate}}` on a 429. */
function readFallback(value: unknown): CliFallback | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const fallback: CliFallback = {};
  if (typeof record.check === "string" && record.check.trim() !== "") {
    fallback.check = record.check;
  }
  if (typeof record.gate === "string" && record.gate.trim() !== "") {
    fallback.gate = record.gate;
  }
  return fallback.check !== undefined || fallback.gate !== undefined ? fallback : null;
}

async function readErrorBody(response: Response): Promise<ErrorBody> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return { detail: null, fallback: null };
  }
  if (body === null || typeof body !== "object") {
    return { detail: null, fallback: null };
  }
  const record = body as { detail?: unknown; fallback?: unknown };
  let detail: string | null = null;
  const raw = record.detail;
  if (typeof raw === "string" && raw.trim() !== "") detail = raw;
  // FastAPI answers a validation error with a list of {loc, msg, type}.
  if (Array.isArray(raw)) {
    const messages = raw
      .map((item) =>
        item !== null && typeof item === "object" && "msg" in item
          ? String((item as { msg: unknown }).msg)
          : null,
      )
      .filter((item): item is string => item !== null && item !== "");
    if (messages.length > 0) detail = messages.join("; ");
  }
  return { detail, fallback: readFallback(record.fallback) };
}

async function request<T>(path: string, init: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, init);
  } catch (caught) {
    // An abort (unmount, new scan id) is not a network failure.
    if (isAbortError(caught, init.signal ?? undefined)) throw caught;
    throw new ApiError(NETWORK_ERROR_MESSAGE, { status: null, retryable: true });
  }
  if (!response.ok) {
    const retryAfterSeconds = parseRetryAfter(response.headers.get("Retry-After"));
    const { detail, fallback } = await readErrorBody(response);
    throw new ApiError(messageFor(response.status, retryAfterSeconds, detail), {
      status: response.status,
      retryAfterSeconds,
      detail,
      fallback,
    });
  }
  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError(
      "The Raksa API returned an unexpected response. Reload the page and try again.",
      { status: response.status, retryable: false },
    );
  }
}

/** `POST /api/v1/scans` — queue a scan and get it back as `QUEUED`. */
export async function startScan(
  body: ScanRequest,
  options: RequestOptions = {},
): Promise<ScanResponse> {
  return request<ScanResponse>(`${API_BASE}/scans`, {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: options.signal,
  });
}

/** `GET /api/v1/scans/{scan_id}` — the current state of one scan. */
export async function getScan(
  scanId: string,
  options: RequestOptions = {},
): Promise<ScanResponse> {
  return request<ScanResponse>(`${API_BASE}/scans/${encodeURIComponent(scanId)}`, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal: options.signal,
  });
}
