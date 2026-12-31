// Reads the running Raksa version from GET /api/v1/health.
//
// Install commands use the release tag `v<version>` from this hook. When the
// request fails, `tag` is null and `error` is set; callers hide the command
// and link to the README instead.

import { useEffect, useState } from "react";

import { API_BASE, NETWORK_ERROR_MESSAGE } from "./client";

export const HEALTH_URL = `${API_BASE}/health`;
export const README_URL =
  "https://github.com/maziazi-labs/raksa/blob/main/README.md";

export interface UseVersionResult {
  /** Server version without a leading `v`, or null while loading or on failure. */
  version: string | null;
  /** Release tag for install commands, `v<version>`, or null when unavailable. */
  tag: string | null;
  /** User-facing failure message, or null. When set, hide commands and show README_URL. */
  error: string | null;
  /** Where to send the reader when the version cannot be read. */
  readmeUrl: string;
}

const INITIAL: UseVersionResult = {
  version: null,
  tag: null,
  error: null,
  readmeUrl: README_URL,
};

function versionFrom(body: unknown): string | null {
  if (body === null || typeof body !== "object" || !("version" in body)) return null;
  const version = (body as { version: unknown }).version;
  if (typeof version !== "string") return null;
  const trimmed = version.trim();
  if (trimmed === "") return null;
  return trimmed.startsWith("v") ? trimmed.slice(1) : trimmed;
}

async function getVersion(signal: AbortSignal): Promise<string> {
  let response: Response;
  try {
    response = await fetch(HEALTH_URL, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal,
    });
  } catch (caught) {
    if (signal.aborted) throw caught;
    throw new Error(NETWORK_ERROR_MESSAGE);
  }
  if (!response.ok) {
    throw new Error(`Could not read the Raksa version (status ${response.status}).`);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Error("The Raksa API returned an unexpected response.");
  }
  const version = versionFrom(body);
  if (version === null) {
    throw new Error("The Raksa API returned an unexpected version.");
  }
  return version;
}

export function useVersion(): UseVersionResult {
  const [result, setResult] = useState<UseVersionResult>(INITIAL);

  useEffect(() => {
    const controller = new AbortController();
    void getVersion(controller.signal).then(
      (version) => {
        if (controller.signal.aborted) return;
        setResult({ version, tag: `v${version}`, error: null, readmeUrl: README_URL });
      },
      (caught: unknown) => {
        if (controller.signal.aborted) return;
        setResult({
          version: null,
          tag: null,
          error: caught instanceof Error ? caught.message : String(caught),
          readmeUrl: README_URL,
        });
      },
    );
    return () => controller.abort();
  }, []);

  return result;
}
