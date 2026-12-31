import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { FIXTURES_URL } from "./panels/Target";
import type { FixtureSummary } from "./panels/Target";
import type { ScanResponse } from "./api/schema";
import { App } from "./App";

const FIXTURES: FixtureSummary[] = [
  {
    id: "idor-invoice",
    title: "Invoice IDOR",
    summary: "Tenant A reads tenant B's invoice.",
    vuln_class: "idor",
    source: "from fastapi import FastAPI\n",
  },
];

const QUEUED: ScanResponse = {
  scan_id: "scan-1",
  status: "QUEUED",
  stages: [],
};

const COMPLETED: ScanResponse = {
  scan_id: "scan-1",
  status: "COMPLETED",
  execution_mode: "LIVE_DOCKER_SANDBOX",
  verdict: "PASS_NO_EXPLOIT_CONFIRMED",
  stages: [],
};

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

interface FakeServerOptions {
  poll?: () => Response | Promise<Response>;
  submit?: () => Response | Promise<Response>;
}

function fakeServer(options: FakeServerOptions = {}) {
  const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === FIXTURES_URL) return jsonResponse(FIXTURES);
    if (url === "/api/v1/scans" && init?.method === "POST") {
      return options.submit ? options.submit() : jsonResponse(QUEUED, 202);
    }
    if (url.startsWith("/api/v1/scans/")) {
      return options.poll ? options.poll() : jsonResponse(COMPLETED);
    }
    return jsonResponse({ detail: "not found" }, 404);
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

async function startFirstScan() {
  fireEvent.click(await screen.findByRole("button", { name: /Invoice IDOR/ }));
  fireEvent.click(screen.getByRole("button", { name: "Run security gate" }));
  return screen.findByText("Scan scan-1 started.");
}

function setHash(hash: string) {
  window.history.replaceState(null, "", hash);
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}

beforeEach(() => {
  window.history.replaceState(null, "", "#/playground");
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.localStorage.clear();
  window.history.replaceState(null, "", "#/playground");
  document.documentElement.classList.remove("dark");
});

test("renders the three dashboard panels and a keyboard skip link", () => {
  fakeServer();
  render(<App />);
  for (const name of ["Target", "Trace", "Verdict"]) {
    expect(screen.getByRole("region", { name })).toBeTruthy();
  }
  const skip = screen.getByRole("link", { name: "Skip to main content" });
  expect(skip.getAttribute("href")).toBe("#main");
  expect(document.getElementById("main")).toBeTruthy();
});

test("renders the header with links only to pages that exist", async () => {
  fakeServer();
  render(<App />);
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  const header = document.querySelector("header");
  expect(header?.textContent).toContain("Raksa");
  expect(header?.textContent).toContain("Security gate for FastAPI services");
  const nav = screen.getByRole("navigation", { name: "Main" });
  expect(within(nav).getAllByRole("link").map((link) => link.textContent)).toEqual([
    "Home",
    "Playground",
    "Docs",
    "CLI",
    "MCP",
    "GitHub Action",
  ]);
});

test("renders the footer on every page", async () => {
  fakeServer();
  render(<App />);
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  const footer = document.querySelector("footer");
  expect(footer?.textContent).toContain("Made by Maziazi Labs");
  expect(footer?.textContent).toContain(
    "© 2026 Maziazi Labs. Open source, Apache License 2.0.",
  );
  expect(
    within(footer as HTMLElement)
      .getAllByRole("link")
      .map((link) => link.textContent),
  ).toEqual([
    "Made by Maziazi Labs",
    "GitHub repository",
    "Docs",
    "Common questions",
    "License",
    "Report a security problem",
  ]);
});

test("shows Home at #/ and the playground at #/playground", async () => {
  fakeServer();
  setHash("#/");
  render(<App />);
  expect(
    screen.getByRole("heading", {
      level: 1,
      name: "Find the leak before someone else does",
    }),
  ).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Invoice IDOR/ })).toBeNull();
  expect(screen.getByRole("link", { name: "Home" }).getAttribute("aria-current")).toBe(
    "page",
  );
  expect(
    screen.getByRole("link", { name: "Playground" }).getAttribute("aria-current"),
  ).toBeNull();

  setHash("#/playground");
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  expect(screen.getByRole("heading", { level: 1, name: "Playground" })).toBeTruthy();
  expect(
    screen.getByRole("link", { name: "Playground" }).getAttribute("aria-current"),
  ).toBe("page");
  expect(screen.getByRole("link", { name: "Home" }).getAttribute("aria-current")).toBeNull();
});

test("renders the CLI, MCP and GitHub Action guide routes", async () => {
  fakeServer();
  setHash("#/cli");
  render(<App />);
  expect(
    await screen.findByRole("heading", { level: 1, name: "Raksa in the terminal" }),
  ).toBeTruthy();

  setHash("#/mcp");
  await waitFor(() => {
    expect(
      screen.getByRole("heading", { level: 1, name: "Raksa in your editor" }),
    ).toBeTruthy();
  });

  setHash("#/action");
  await waitFor(() => {
    expect(
      screen.getByRole("heading", { level: 1, name: "Raksa on pull requests" }),
    ).toBeTruthy();
  });
});

test("opens the start page for an unknown route", async () => {
  fakeServer();
  setHash("#/does-not-exist");
  render(<App />);
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  expect(screen.getByRole("heading", { level: 1, name: "Playground" })).toBeTruthy();
  expect(
    screen.getByRole("link", { name: "Playground" }).getAttribute("aria-current"),
  ).toBe("page");
  await waitFor(() => expect(window.location.hash).toBe("#/playground"));
});

test("moves focus to the page heading after a route change", async () => {
  fakeServer();
  setHash("#/");
  render(<App />);
  const homeHeading = screen.getByRole("heading", {
    level: 1,
    name: "Find the leak before someone else does",
  });
  expect(document.activeElement).not.toBe(homeHeading);

  setHash("#/playground");
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  const playgroundHeading = screen.getByRole("heading", { level: 1, name: "Playground" });
  await waitFor(() => expect(document.activeElement).toBe(playgroundHeading));
});

test("starts and reads a scan from #/playground", async () => {
  fakeServer();
  setHash("#/playground");
  render(<App />);
  await startFirstScan();
  expect(await screen.findByRole("region", { name: "Trace table" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "No exploit confirmed" })).toBeTruthy();
});

test("explains how a scan works before the first scan", async () => {
  fakeServer();
  render(<App />);

  const guide = screen.getByRole("region", { name: "How a scan works" });
  expect(guide.textContent).toContain("Pick a built-in fixture or paste a FastAPI file");
  expect(guide.textContent).toContain("what was exploited, what was fixed");
  await screen.findByRole("button", { name: /Invoice IDOR/ });

  await startFirstScan();
  expect(await screen.findByRole("region", { name: "Trace table" })).toBeTruthy();
  expect(screen.queryByRole("region", { name: "How a scan works" })).toBeNull();
});

test("shows empty states with no invented numbers before a scan", async () => {
  fakeServer();
  render(<App />);
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  expect(screen.getByRole("region", { name: "Trace" }).textContent).toContain(
    "No trace yet.",
  );
  expect(screen.getByRole("region", { name: "Verdict" }).textContent).toContain(
    "No verdict yet.",
  );
  const shellText = [
    document.querySelector("header")?.textContent,
    screen.getByRole("region", { name: "Trace" }).textContent,
    screen.getByRole("region", { name: "Verdict" }).textContent,
    screen.getByRole("link", { name: "Skip to main content" }).textContent,
  ].join(" ");
  expect(shellText).not.toMatch(/\d/);
});

test("shows loading states while the first poll is in flight", async () => {
  fakeServer({ poll: () => new Promise(() => {}) });
  render(<App />);
  await startFirstScan();
  expect(screen.getByRole("region", { name: "Trace" }).textContent).toContain(
    "Loading the trace",
  );
  expect(screen.getByRole("region", { name: "Verdict" }).textContent).toContain(
    "Loading the verdict",
  );
});

test("shows the trace and verdict once the scan has an answer", async () => {
  fakeServer();
  render(<App />);
  await startFirstScan();
  expect(await screen.findByRole("region", { name: "Trace table" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "No exploit confirmed" })).toBeTruthy();
});

test("shows the rate-limited state with the Retry-After message", async () => {
  fakeServer({
    poll: () => jsonResponse({ detail: "slow down" }, 429, { "Retry-After": "5" }),
  });
  render(<App />);
  await startFirstScan();
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Rate limited");
  expect(alert.textContent).toContain("Too many requests. Try again in 5 seconds.");
});

test("keeps the last scan visible under a transient rate-limit notice", async () => {
  let polls = 0;
  fakeServer({
    poll: () => {
      polls += 1;
      return polls === 1
        ? jsonResponse({
            ...COMPLETED,
            status: "RUNNING",
            verdict: null,
            stages: [{ stage: "recon", status: "RUNNING" }],
          })
        : jsonResponse({ detail: "slow down" }, 429, { "Retry-After": "5" });
    },
  });
  render(<App />);
  await startFirstScan();
  expect(await screen.findByRole("region", { name: "Trace table" })).toBeTruthy();
  expect((await screen.findByRole("alert")).textContent).toContain("Rate limited");
  expect(screen.getByRole("region", { name: "Trace table" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "No verdict yet" })).toBeTruthy();
});

test("shows the expired state and lets the user start over", async () => {
  fakeServer({
    poll: () => jsonResponse({ detail: "unknown scan" }, 404),
  });
  render(<App />);
  await startFirstScan();
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("no longer available");
  const reset = screen.getByRole("button", { name: "Start a new scan" });
  fireEvent.click(reset);
  await waitFor(() => {
    expect(screen.queryByRole("alert")).toBeNull();
  });
  expect(screen.getByRole("region", { name: "Trace" }).textContent).toContain(
    "No trace yet.",
  );
});

test("shows an error state and retries on demand", async () => {
  let requests = 0;
  fakeServer({
    poll: () => {
      requests += 1;
      return requests === 1
        ? jsonResponse({ detail: "service unavailable" }, 503)
        : jsonResponse(COMPLETED);
    },
  });
  render(<App />);
  await startFirstScan();
  expect((await screen.findByRole("alert")).textContent).toContain(
    "Could not load this scan",
  );
  fireEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { name: "No exploit confirmed" })).toBeTruthy();
});

test("is dark only: no theme toggle and no stored preference written", () => {
  fakeServer();
  window.localStorage.clear();
  const setItem = vi.spyOn(Storage.prototype, "setItem");
  render(<App />);
  expect(screen.queryByRole("button", { name: /dark mode/i })).toBeNull();
  expect(document.documentElement.classList.contains("dark")).toBe(true);
  expect(window.localStorage.length).toBe(0);
  expect(setItem).not.toHaveBeenCalled();
});
