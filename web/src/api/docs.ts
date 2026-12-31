// Read-only Docs API: the menu and one page, fetched from /api/v1/docs.
//
// Both routes are served by FastAPI from the `gitbook` branch. Errors reuse
// `ApiError` so the Docs page can tell a missing page from a failed request.
// Nothing here writes or caches: the server caches for five minutes.

import { API_BASE, ApiError, NETWORK_ERROR_MESSAGE } from "./client";
import type { DocPage, DocsMenu } from "./schema";

export interface DocsRequestOptions {
  signal?: AbortSignal;
}

export function docSlug(path: string): string {
  return path.replace(/\.md$/, "");
}

async function request<T>(path: string, options: DocsRequestOptions = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: options.signal,
    });
  } catch (caught) {
    if (options.signal?.aborted || (caught instanceof Error && caught.name === "AbortError")) {
      throw caught;
    }
    throw new ApiError(NETWORK_ERROR_MESSAGE, { status: null, retryable: true });
  }
  if (!response.ok) {
    let detail: string | null = null;
    try {
      const body: unknown = await response.json();
      if (body !== null && typeof body === "object" && "detail" in body) {
        const value = (body as { detail: unknown }).detail;
        if (typeof value === "string" && value.trim() !== "") detail = value;
      }
    } catch {
      detail = null;
    }
    throw new ApiError(detail ?? `The request failed with status ${response.status}.`, {
      status: response.status,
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

/** `GET /api/v1/docs` — the menu groups and their pages. */
export function getDocsMenu(options: DocsRequestOptions = {}): Promise<DocsMenu> {
  return request<DocsMenu>(`${API_BASE}/docs`, options);
}

/** `GET /api/v1/docs/{path}` — one page by its path from SUMMARY.md (with `.md`). */
export function getDocPage(path: string, options: DocsRequestOptions = {}): Promise<DocPage> {
  const encoded = path
    .split("/")
    .map((part) => encodeURIComponent(part))
    .join("/");
  return request<DocPage>(`${API_BASE}/docs/${encoded}`, options);
}
