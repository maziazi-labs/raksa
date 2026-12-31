import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import type { ScanResponse } from "../api/schema";
import patchRejectedRaw from "../test/responses/patch-rejected.json?raw";
import patchedRaw from "../test/responses/patched.json?raw";
import { VerdictPanel } from "./VerdictPanel";

interface Recording {
  response: ScanResponse;
}

const PATCHED = (JSON.parse(patchedRaw) as Recording).response;
const PATCH_REJECTED = (JSON.parse(patchRejectedRaw) as Recording).response;

const VERDICT_TITLES: Record<NonNullable<ScanResponse["verdict"]>, string> = {
  PASS_NO_EXPLOIT_CONFIRMED: "No exploit confirmed",
  BLOCKED_EXPLOIT_CONFIRMED: "Exploit confirmed, patching disabled",
  PATCHED_VERIFIED: "Exploit proven, verified patch ready",
  NEEDS_HUMAN_REVIEW: "Needs human review",
  ERROR_DEGRADED: "Static checks only, live gate not run",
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
const CANARY = "[CANARY_CAPTURED]";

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

test("renders all five verdicts with the cloth banner, title and exit code", () => {
  for (const [verdict, title] of Object.entries(VERDICT_TITLES)) {
    const { container, unmount } = render(
      <VerdictPanel scan={makeScan(verdict as NonNullable<ScanResponse["verdict"]>)} />,
    );
    expect(screen.getByRole("heading", { name: title })).toBeTruthy();
    expect(screen.getByText(/^exit [012]$/)).toBeTruthy();
    expect(container.querySelector("svg")?.getAttribute("aria-hidden")).toBe("true");
    unmount();
  }
});

test("NEEDS_HUMAN_REVIEW uses both titles according to the exploit proof", () => {
  const { rerender } = render(<VerdictPanel scan={makeScan("NEEDS_HUMAN_REVIEW")} />);
  expect(screen.getByRole("heading", { name: "Needs human review" })).toBeTruthy();
  expect(screen.getByText(/were not attacked/)).toBeTruthy();

  const provenLeak: ScanResponse = {
    ...makeScan("NEEDS_HUMAN_REVIEW"),
    review_reason: "no patch passed verification",
    transcripts: [
      {
        phase: "exploit",
        request: { method: "GET", path: "/invoices/2" },
        status: 200,
        body: CANARY,
      },
    ],
  };
  rerender(<VerdictPanel scan={provenLeak} />);
  expect(screen.getByRole("heading", { name: "Exploit confirmed, patch incomplete" })).toBeTruthy();
});

test("shows an <img onerror> in a response as text, never as HTML", () => {
  const { container } = render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  expect(screen.getByText(XSS)).toBeTruthy();
  expect(container.querySelector("img")).toBeNull();
});

test("renders a <script> in untrusted fields as text", () => {
  const scan: ScanResponse = {
    ...makeScan("NEEDS_HUMAN_REVIEW"),
    review_reason: "<script>alert(1)</script>",
    unified_diff: "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-<script>alert(1)</script>\n+safe",
  };
  const { container } = render(<VerdictPanel scan={scan} />);
  expect(screen.getByText("<script>alert(1)</script>")).toBeTruthy();
  expect(container.querySelector("script")).toBeNull();
});

test("shows the impact card, proof before and after, and unresolved sinks", () => {
  render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  expect(screen.getByText("Someone could read another tenant's invoice.")).toBeTruthy();
  expect(screen.getByText("The sandbox captured the canary before the patch.")).toBeTruthy();
  expect(screen.getByText("The patch checks ownership before returning the row.")).toBeTruthy();
  expect(screen.getByRole("heading", { name: "What was exploited" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "What was fixed" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "How the fix was proven" })).toBeTruthy();
  expect(screen.getByText("GET /invoices/1")).toBeTruthy();
  expect(screen.getAllByText("GET /invoices/2").length).toBeGreaterThan(0);
  expect(screen.getByText(/app\.py:12/)).toBeTruthy();
  expect(screen.getByText("db.query(Invoice)")).toBeTruthy();
  expect(screen.getByText(/were not attacked/)).toBeTruthy();
});

test("orders the verdict first, then the explanation as exploited, fixed, proven", () => {
  render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);

  const verdict = screen.getByRole("region", { name: "Verdict" });
  const exploited = screen.getByRole("heading", { name: "What was exploited" });
  const fixed = screen.getByRole("heading", { name: "What was fixed" });
  const proven = screen.getByRole("heading", { name: "How the fix was proven" });
  expect(
    verdict.compareDocumentPosition(exploited) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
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

test("a diff from NEEDS_HUMAN_REVIEW is never shown as verified", () => {
  const { rerender } = render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  expect(screen.getByRole("heading", { name: /Verified patch/ })).toBeTruthy();
  expect(screen.queryByText(/not verified/i)).toBeNull();

  rerender(<VerdictPanel scan={makeScan("NEEDS_HUMAN_REVIEW")} />);
  expect(screen.queryByRole("heading", { name: /Verified patch/ })).toBeNull();
  expect(screen.getByText(/not verified/i)).toBeTruthy();

  rerender(<VerdictPanel scan={PATCH_REJECTED} />);
  expect(screen.queryByRole("heading", { name: /Verified patch/ })).toBeNull();
  expect(screen.getByText(/not verified/i)).toBeTruthy();
});

test("marks a removed line leak-field and an added line intact-field, keeping the signs", () => {
  const { container } = render(<VerdictPanel scan={makeScan("PATCHED_VERIFIED")} />);
  const lines = Array.from(container.querySelectorAll("[data-diff-line]"));
  const removed = lines.find((line) => line.textContent?.includes("return db.query(Invoice).get(id)"));
  const added = lines.find((line) =>
    line.textContent?.includes("filter_by(owner=current_user)"),
  );
  expect(removed?.textContent?.startsWith("- ")).toBe(true);
  expect(added?.textContent?.startsWith("+ ")).toBe(true);
  expect(removed?.className).toContain("bg-leak-field");
  expect(added?.className).toContain("bg-intact-field");
});

test("opens on the proof without tabs and keeps the trace in a closed details for a proven leak with no patch", () => {
  const { container } = render(<VerdictPanel scan={PATCH_REJECTED} />);
  expect(screen.getByRole("heading", { name: "Exploit confirmed, patch incomplete" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Normal request" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Attack" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "No patch passed the checks in time" })).toBeTruthy();
  expect(screen.getAllByText(CANARY)[0]?.tagName).toBe("MARK");
  expect(container.querySelector('[role="tablist"]')).toBeNull();
  const details = Array.from(container.querySelectorAll("details")).find(
    (item) => item.querySelector("summary")?.textContent === "Trace",
  );
  expect(details?.hasAttribute("open")).toBe(false);
  expect(details?.textContent).toContain("Trace");
});

test("omits the Run again button when VerdictPanel has no onRunAgain callback", () => {
  render(<VerdictPanel scan={PATCH_REJECTED} />);
  expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
});

test("shows a stored result notice above the verdict and never replaces it", () => {
  const scan: ScanResponse = {
    ...PATCHED,
    review_reason: "replay: a stored result is shown because the daily budget is used up",
  };
  render(<VerdictPanel scan={scan} />);
  const notice = screen.getByRole("status");
  expect(notice.textContent).toContain("Stored result");
  expect(notice.textContent).toContain("replay:");
  expect(screen.getByRole("heading", { name: "Exploit proven, verified patch ready" })).toBeTruthy();
  const banner = screen.getByRole("heading", { name: "Exploit proven, verified patch ready" });
  expect(
    notice.compareDocumentPosition(banner) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
});

test("offers copy patch and export report", async () => {
  const writeText = vi.fn(async (_text: string) => {});
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

  render(<VerdictPanel scan={PATCHED} onOpenReport={vi.fn()} />);
  expect(screen.getByRole("button", { name: /Open the full report/i })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /Copy Patch/i }));
  await waitFor(() => {
    expect(writeText).toHaveBeenCalledTimes(1);
  });
  expect(writeText.mock.calls[0]?.[0]).toContain('invoice["tenant"] != tenant');
});
