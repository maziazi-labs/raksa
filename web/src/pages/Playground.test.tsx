import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { FIXTURES_URL } from "../panels/Target";
import type { FixtureSummary } from "../panels/Target";
import { Playground } from "./Playground";

const FIXTURES: FixtureSummary[] = [
  {
    id: "idor-invoice",
    title: "Invoice IDOR",
    summary: "Tenant A reads tenant B's invoice.",
    vuln_class: "idor",
    source: "from fastapi import FastAPI\n",
  },
];

const SCAN = {
  scan_id: "scan-1",
  status: "COMPLETED",
  execution_mode: "LIVE_DOCKER_SANDBOX",
  verdict: "PATCHED_VERIFIED",
  stages: [],
  unified_diff: "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b",
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function stubServer() {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === FIXTURES_URL) return json(FIXTURES);
      if (url === "/api/v1/health") {
        return json({
          status: "ok",
          version: "1.0.0",
          execution_modes: { LIVE_DOCKER_SANDBOX: "Ran in a local Docker container." },
        });
      }
      if (url === "/api/v1/scans" && init?.method === "POST") return json(SCAN);
      if (url === "/api/v1/scans/scan-1/export?format=md") {
        return new Response("PATCHED_VERIFIED\n", { status: 200 });
      }
      if (url.startsWith("/api/v1/scans/")) return json(SCAN);
      return json({ detail: "not found" }, 404);
    }),
  );
}

async function finishScan() {
  fireEvent.click(await screen.findByRole("button", { name: /Invoice IDOR/ }));
  fireEvent.click(screen.getByRole("button", { name: "Run security gate" }));
  await screen.findByRole("heading", { name: "Exploit proven, verified patch ready" });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("shows the verdict as the first thing in the result column after a scan ends", async () => {
  stubServer();
  const { container } = render(<Playground />);
  await finishScan();

  const result = container.querySelector("#result");
  expect(result?.firstElementChild?.getAttribute("aria-label")).toBe("Verdict");
  expect(screen.getByText("Ran in a local Docker container.")).toBeTruthy();
});

test("opens the report from the export endpoint and returns to the result", async () => {
  stubServer();
  render(<Playground />);
  await finishScan();

  fireEvent.click(screen.getByRole("button", { name: "Open the full report" }));
  expect(await screen.findByText(/PATCHED_VERIFIED/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Back to the result" }));
  expect(screen.getByRole("heading", { name: "Exploit proven, verified patch ready" })).toBeTruthy();
});
