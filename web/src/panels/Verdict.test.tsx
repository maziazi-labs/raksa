import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import type { ScanResponse } from "../api/schema";
import { VerdictPanel } from "./VerdictPanel";

const VERDICT_WORDS: Record<NonNullable<ScanResponse["verdict"]>, string> = {
  PASS_NO_EXPLOIT_CONFIRMED: "No exploit was confirmed in this run.",
  BLOCKED_EXPLOIT_CONFIRMED: "An exploit was confirmed in the sandbox. Do not merge this change.",
  PATCHED_VERIFIED: "An exploit was confirmed, and it no longer worked after the patch.",
  NEEDS_HUMAN_REVIEW: "This run could not decide. A person must review the change.",
  ERROR_DEGRADED: "The checks did not finish. This is not a pass.",
};

const DIFF = [
  "--- a/app.py",
  "+++ b/app.py",
  "@@ -1,2 +1,2 @@",
  "-    return db.query(Invoice).get(id)",
  "+    return db.query(Invoice).filter_by(owner=current_user).get(id)",
  "     return row",
].join("\n");

const XSS = '<img onerror="alert(1)">';

function makeScan(verdict: ScanResponse["verdict"]): ScanResponse {
  return {
    scan_id: "scan-42",
    status: "COMPLETED",
    verdict,
    impact_card: {
      risk_plain_english: "Someone could read another tenant's invoice.",
      sandbox_proof_summary: "The sandbox captured the canary before the patch.",
      why_fix_is_safe: "The patch checks ownership before returning the row.",
    },
    transcripts: [
      {
        request: { method: "GET", path: "/invoices/1" },
        status: 200,
        body: '{"ok":true}',
        phase: "baseline",
      },
      {
        request: { method: "GET", path: "/invoices/2" },
        status: 200,
        body: XSS,
        phase: "exploit",
      },
      {
        request: { method: "GET", path: "/invoices/2" },
        status: 403,
        body: "forbidden",
        phase: "verify",
      },
    ],
    unresolved_sinks: [
      {
        file: "app.py",
        line: 12,
        vuln_class: "idor",
        call: "db.query(Invoice)",
        handler: "get_invoice",
      },
    ],
    unified_diff: DIFF,
  };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("renders all five verdicts in words, with an icon and a color", () => {
  for (const [verdict, words] of Object.entries(VERDICT_WORDS)) {
    const { container, unmount } = render(
      <VerdictPanel scan={makeScan(verdict as NonNullable<ScanResponse["verdict"]>)} />,
    );
    expect(screen.getByText(words)).toBeTruthy();
    const icon = container.querySelector('[data-testid="verdict-icon"]');
    expect(icon?.textContent?.trim()).not.toBe("");
    expect(icon?.className).toMatch(/bg-/);
    unmount();
  }
});

test("shows an <img onerror> in a response as text, never as HTML", () => {
  const { container } = render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  expect(screen.getByText(XSS)).toBeTruthy();
  expect(container.querySelector("img")).toBeNull();
});

test("shows the impact card, proof before and after, and unresolved sinks", () => {
  render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  expect(screen.getByText("Someone could read another tenant's invoice.")).toBeTruthy();
  expect(screen.getByText("The sandbox captured the canary before the patch.")).toBeTruthy();
  expect(screen.getByText("The patch checks ownership before returning the row.")).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Before the patch" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "After the patch" })).toBeTruthy();
  expect(screen.getByText("GET /invoices/1")).toBeTruthy();
  expect(screen.getAllByText("GET /invoices/2").length).toBeGreaterThan(0);
  expect(screen.getByText(/app\.py:12/)).toBeTruthy();
  expect(screen.getByText("db.query(Invoice)")).toBeTruthy();
  expect(screen.getByText(/were not attacked/)).toBeTruthy();
});

test("orders the explanation as what was exploited, what was fixed and how it was proven", () => {
  render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);

  const exploited = screen.getByRole("heading", { name: "What was exploited" });
  const fixed = screen.getByRole("heading", { name: "What was fixed" });
  const proven = screen.getByRole("heading", { name: "How the fix was proven" });
  expect(
    exploited.compareDocumentPosition(fixed) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
  expect(
    fixed.compareDocumentPosition(proven) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
});

test("shows the sandbox checks that proved the fix", () => {
  const scan: ScanResponse = {
    ...makeScan("PATCHED_VERIFIED"),
    oracle_result: {
      boot_ok: true,
      health_status: 200,
      exploit_blocked: true,
      canary_leaked: false,
      smoke_tests_passed: true,
      promoted_smoke_count: 2,
    },
  };
  render(<VerdictPanel scan={scan} />);

  expect(screen.getByText("App started: yes")).toBeTruthy();
  expect(screen.getByText("Health status: 200")).toBeTruthy();
  expect(screen.getByText("Exploit blocked: yes")).toBeTruthy();
  expect(screen.getByText("Planted secret leaked: no")).toBeTruthy();
  expect(screen.getByText("Normal requests still work: yes (2 compared)")).toBeTruthy();
});

test("shows failed sandbox checks and the failure reason unconcealed", () => {
  const scan: ScanResponse = {
    ...makeScan("NEEDS_HUMAN_REVIEW"),
    oracle_result: {
      boot_ok: true,
      health_status: 200,
      exploit_blocked: false,
      canary_leaked: true,
      smoke_tests_passed: false,
      promoted_smoke_count: 0,
      failure_reason: "the exploit still worked",
    },
  };
  render(<VerdictPanel scan={scan} />);

  expect(screen.getByText("Exploit blocked: no")).toBeTruthy();
  expect(screen.getByText("Planted secret leaked: yes")).toBeTruthy();
  expect(screen.getByText("Normal requests still work: not checked (0 compared)")).toBeTruthy();
  expect(screen.getByText("Failure reason: the exploit still worked")).toBeTruthy();
});

test("shows explicit empty states when the API sent no evidence", () => {
  render(
    <VerdictPanel
      scan={{ scan_id: "scan-empty", status: "COMPLETED", verdict: "PASS_NO_EXPLOIT_CONFIRMED" }}
    />,
  );

  expect(screen.getByText("No impact card in this run.")).toBeTruthy();
  expect(screen.getByText("No before-patch proof was recorded.")).toBeTruthy();
  expect(screen.getByText("No diff in this run.")).toBeTruthy();
  expect(
    screen.getByText(
      "No impact card was recorded, so there is no sandbox proof summary or fix-safety note.",
    ),
  ).toBeTruthy();
  expect(screen.getByText("No sandbox check result in this run.")).toBeTruthy();
  expect(screen.getByText("No after-patch proof was recorded.")).toBeTruthy();
  expect(screen.getByText("No unresolved sinks reported.")).toBeTruthy();
  expect(screen.queryByText(/were not attacked/)).toBeNull();
});

test("renders a side-by-side diff and marks a NEEDS_HUMAN_REVIEW diff as not verified", () => {
  const { rerender } = render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  expect(screen.getByText(/return db\.query\(Invoice\)\.get\(id\)/)).toBeTruthy();
  expect(
    screen.getByText(/return db\.query\(Invoice\)\.filter_by\(owner=current_user\)\.get\(id\)/),
  ).toBeTruthy();
  expect(screen.queryByText(/not verified/i)).toBeNull();

  rerender(<VerdictPanel scan={makeScan("NEEDS_HUMAN_REVIEW")} />);
  expect(screen.getByText(/not verified/i)).toBeTruthy();
});

test("marks a removed cell rose and an added cell emerald, keeping the signs", () => {
  const { container } = render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  const cells = Array.from(container.querySelectorAll("td"));
  const removed = cells.find((cell) =>
    cell.textContent?.includes("return db.query(Invoice).get(id)"),
  );
  const added = cells.find((cell) =>
    cell.textContent?.includes("filter_by(owner=current_user)"),
  );
  expect(removed?.textContent?.startsWith("- ")).toBe(true);
  expect(added?.textContent?.startsWith("+ ")).toBe(true);
  expect(removed?.className).toContain("bg-rose-50");
  expect(removed?.className).toContain("dark:bg-rose-950/50");
  expect(added?.className).toContain("bg-emerald-50");
  expect(added?.className).toContain("dark:bg-emerald-950/50");
  expect(removed?.className).not.toBe(added?.className);
});

test("offers copy and export links", async () => {
  const writeText = vi.fn(async (_text: string) => {});
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

  render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  expect(
    screen.getByRole("link", { name: /export markdown/i }).getAttribute("href"),
  ).toBe("/api/v1/scans/scan-42/export?format=md");
  expect(
    screen.getByRole("link", { name: /export json/i }).getAttribute("href"),
  ).toBe("/api/v1/scans/scan-42/export?format=json");

  fireEvent.click(screen.getByRole("button", { name: /copy/i }));
  await waitFor(() => {
    expect(writeText).toHaveBeenCalledTimes(1);
  });
  expect(writeText.mock.calls[0]?.[0]).toContain(VERDICT_WORDS.PATCHED_VERIFIED);
});
