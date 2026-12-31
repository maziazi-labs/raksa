import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import type { ScanResponse } from "../api/schema";
import patchedRaw from "../test/responses/patched.json?raw";
import { HttpProof } from "./HttpProof";

interface Recording {
  response: ScanResponse;
}

const PATCHED = (JSON.parse(patchedRaw) as Recording).response;
const CANARY = "[CANARY_CAPTURED]";
const XSS = '<script>alert(1)</script><img onerror="alert(1)">';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("shows the normal request, the attack, and the canary as highlighted text", () => {
  const scan: ScanResponse = {
    scan_id: "scan-1",
    status: "COMPLETED",
    transcripts: [
      {
        phase: "baseline",
        request: { method: "GET", path: "/invoices/1", headers: { Authorization: "[REDACTED]" } },
        status: 200,
        body: '{"id":1}',
      },
      {
        phase: "exploit",
        request: { method: "GET", path: "/invoices/2", headers: { Authorization: "[REDACTED]" } },
        status: 200,
        body: `{"note":"${CANARY}"}`,
      },
    ],
  };
  const { container } = render(<HttpProof scan={scan} />);

  expect(screen.getByRole("heading", { name: "Normal request" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Attack" })).toBeTruthy();
  expect(screen.getAllByText("GET /invoices/1").length).toBeGreaterThan(0);
  expect(screen.getAllByText("GET /invoices/2").length).toBeGreaterThan(0);
  expect(screen.getAllByText("Authorization: [REDACTED]").length).toBeGreaterThan(0);
  expect(screen.getByText(CANARY).tagName).toBe("MARK");
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img")).toBeNull();
});

test("uses ash-field for the baseline even when the owner reads their own secret", () => {
  const scan: ScanResponse = {
    scan_id: "scan-1",
    status: "COMPLETED",
    transcripts: [
      {
        phase: "baseline",
        request: { method: "GET", path: "/invoices/2" },
        status: 200,
        body: CANARY,
      },
      {
        phase: "exploit",
        request: { method: "GET", path: "/invoices/2" },
        status: 200,
        body: CANARY,
      },
    ],
  };
  const { container } = render(<HttpProof scan={scan} />);
  const tiles = Array.from(container.querySelectorAll("[data-status-tile]"));
  expect(tiles).toHaveLength(2);
  expect(tiles[0]?.className).toContain("bg-ash-field");
  expect(tiles[0]?.textContent).toContain("Normal");
  expect(tiles[1]?.className).toContain("bg-leak-field");
  expect(tiles[1]?.textContent).toContain("Leaked");
});

test("shows the same attack after the patch when the API sends verify transcripts", () => {
  const scan: ScanResponse = {
    ...PATCHED,
    transcripts: [
      ...(PATCHED.transcripts ?? []),
      {
        phase: "verify",
        request: { method: "GET", path: "/invoices/2" },
        status: 404,
        body: '{"detail":"Not Found"}',
      },
    ],
  };
  const { container } = render(<HttpProof scan={scan} />);
  expect(screen.getByRole("heading", { name: "Same attack after the patch" })).toBeTruthy();
  const tiles = Array.from(container.querySelectorAll("[data-status-tile]"));
  expect(tiles.at(-1)?.className).toContain("bg-intact-field");
  expect(tiles.at(-1)?.textContent).toContain("404");
  expect(tiles.at(-1)?.textContent).toContain("Blocked");
});

test("uses the leak color for a verify replay when the attack still works", () => {
  const scan: ScanResponse = {
    scan_id: "scan-1",
    status: "COMPLETED",
    transcripts: [
      {
        phase: "verify",
        request: { method: "GET", path: "/invoices/2" },
        status: 200,
        body: CANARY,
      },
    ],
  };
  const { container } = render(<HttpProof scan={scan} />);
  expect(container.querySelector("[data-status-tile]")?.className).toContain("bg-leak-field");
});

test("renders untrusted transcript text as text, never as HTML", () => {
  render(
    <HttpProof
      scan={{
        scan_id: "scan-1",
        status: "COMPLETED",
        transcripts: [
          {
            phase: "exploit",
            request: { method: "GET", path: XSS },
            status: 200,
            headers: { "x-note": XSS },
            body: XSS,
          },
        ],
      }}
    />,
  );
  expect(screen.getByText(XSS)).toBeTruthy();
  expect(document.querySelector("script")).toBeNull();
  expect(document.querySelector("img")).toBeNull();
});

test("keeps response headers in a closed details element", () => {
  render(<HttpProof scan={PATCHED} />);
  const details = document.querySelectorAll("details");
  expect(details.length).toBeGreaterThan(0);
  for (const item of details) expect(item.hasAttribute("open")).toBe(false);
});

test("opens the report page when the callback is used", () => {
  const onOpenReport = vi.fn();
  render(<HttpProof scan={PATCHED} onOpenReport={onOpenReport} />);
  screen.getByRole("button", { name: "Open the full report" }).click();
  expect(onOpenReport).toHaveBeenCalledTimes(1);
});
