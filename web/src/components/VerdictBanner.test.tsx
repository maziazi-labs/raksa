import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";

import type { ScanResponse } from "../api/schema";
import patchRejectedRaw from "../test/responses/patch-rejected.json?raw";
import patchedRaw from "../test/responses/patched.json?raw";
import { VerdictBanner, exitCodeFor, leakProven } from "./VerdictBanner";

interface Recording {
  response: ScanResponse;
}

const PATCHED = (JSON.parse(patchedRaw) as Recording).response;
const PATCH_REJECTED = (JSON.parse(patchRejectedRaw) as Recording).response;

const CANARY = "[CANARY_CAPTURED]";

function makeScan(verdict: NonNullable<ScanResponse["verdict"]>): ScanResponse {
  return { scan_id: "scan-1", status: "COMPLETED", verdict };
}

afterEach(cleanup);

test("covers all five verdicts with the cloth, title, sentence and exit code from DESIGN.md", () => {
  const cases: readonly [NonNullable<ScanResponse["verdict"]>, string, string, number][] = [
    [
      "PASS_NO_EXPLOIT_CONFIRMED",
      "No exploit confirmed",
      "Behavioral HTTP check only. It does not prove absence of unprobed or blind flaws.",
      0,
    ],
    [
      "PATCHED_VERIFIED",
      "Exploit proven, verified patch ready",
      "The patch held in a clean second sandbox. Apply it to turn this check green.",
      1,
    ],
    [
      "BLOCKED_EXPLOIT_CONFIRMED",
      "Exploit confirmed, patching disabled",
      "This run used --no-patch, so no fix was proposed.",
      1,
    ],
    [
      "NEEDS_HUMAN_REVIEW",
      "Needs human review",
      "A person must review this change.",
      1,
    ],
    [
      "ERROR_DEGRADED",
      "Static checks only, live gate not run",
      "This is not a pass.",
      2,
    ],
  ];

  for (const [verdict, title, words, exit] of cases) {
    const scan = makeScan(verdict);
    if (verdict === "NEEDS_HUMAN_REVIEW") scan.review_reason = words;
    const { container, unmount } = render(<VerdictBanner scan={scan} />);
    expect(screen.getByRole("heading", { name: title })).toBeTruthy();
    expect(screen.getByText(words)).toBeTruthy();
    expect(screen.getByText(`exit ${exit}`)).toBeTruthy();
    expect(exitCodeFor(verdict)).toBe(exit);
    const cloth = container.querySelector("svg");
    expect(cloth?.getAttribute("aria-hidden")).toBe("true");
    expect(cloth?.querySelectorAll("path").length ?? 0).toBeGreaterThan(0);
    unmount();
  }
});

test("uses the leak-proven NEEDS_HUMAN_REVIEW words only when an exploit transcript captured the canary", () => {
  const withLeak: ScanResponse = {
    ...makeScan("NEEDS_HUMAN_REVIEW"),
    transcripts: [
      { phase: "baseline", request: { method: "GET", path: "/invoices/2" }, status: 200, body: CANARY },
      { phase: "exploit", request: { method: "GET", path: "/invoices/2" }, status: 200, body: CANARY },
    ],
    review_reason: "no patch passed verification",
  };
  const { container, rerender } = render(<VerdictBanner scan={withLeak} />);
  expect(leakProven(withLeak)).toBe(true);
  expect(screen.getByRole("heading", { name: "Exploit confirmed, patch incomplete" })).toBeTruthy();
  expect(
    screen.getByText("The attack worked, but no patch passed in time. A person must review this change."),
  ).toBeTruthy();
  // The torn cloth has a canary square; the unwoven cloth does not.
  expect(container.querySelector(".fill-canary")).toBeTruthy();

  rerender(<VerdictBanner scan={makeScan("NEEDS_HUMAN_REVIEW")} />);
  expect(leakProven(makeScan("NEEDS_HUMAN_REVIEW"))).toBe(false);
  expect(screen.getByRole("heading", { name: "Needs human review" })).toBeTruthy();
  expect(container.querySelector(".fill-canary")).toBeNull();
});

test("a baseline canary alone never proves a leak", () => {
  const baselineOnly: ScanResponse = {
    ...makeScan("PATCHED_VERIFIED"),
    transcripts: [
      { phase: "baseline", request: { method: "GET", path: "/invoices/2" }, status: 200, body: CANARY },
      { phase: "exploit", request: { method: "GET", path: "/invoices/2" }, status: 403, body: "forbidden" },
    ],
  };
  expect(leakProven(baselineOnly)).toBe(false);
});

test("shows review_reason for NEEDS_HUMAN_REVIEW without a proven leak", () => {
  const scan: ScanResponse = {
    ...makeScan("NEEDS_HUMAN_REVIEW"),
    review_reason: "the model timed out before proposing a patch",
  };
  render(<VerdictBanner scan={scan} />);
  expect(screen.getByText("the model timed out before proposing a patch")).toBeTruthy();
  expect(screen.queryByText("Exploit confirmed, patch incomplete")).toBeNull();
});

test("shows the degraded reason in the ERROR_DEGRADED sentence", () => {
  const scan: ScanResponse = {
    ...makeScan("ERROR_DEGRADED"),
    degraded_reason: "SANDBOX_UNAVAILABLE",
  };
  render(<VerdictBanner scan={scan} />);
  expect(screen.getByText(/SANDBOX_UNAVAILABLE/)).toBeTruthy();
  expect(screen.getByText(/This is not a pass/)).toBeTruthy();
});

test("renders review_reason as text, never as HTML", () => {
  const scan: ScanResponse = {
    ...makeScan("NEEDS_HUMAN_REVIEW"),
    review_reason: '<script>alert(1)</script>',
  };
  const { container } = render(<VerdictBanner scan={scan} />);
  expect(screen.getByText("<script>alert(1)</script>")).toBeTruthy();
  expect(container.querySelector("script")).toBeNull();
});

test("uses the recorded #305 scans for the leak-proven check", () => {
  expect(leakProven(PATCHED)).toBe(true);
  expect(leakProven(PATCH_REJECTED)).toBe(true);
  const { rerender } = render(<VerdictBanner scan={PATCHED} />);
  expect(screen.getByRole("heading", { name: "Exploit proven, verified patch ready" })).toBeTruthy();
  rerender(<VerdictBanner scan={PATCH_REJECTED} />);
  expect(screen.getByRole("heading", { name: "Exploit confirmed, patch incomplete" })).toBeTruthy();
  expect(screen.getByText("exit 1")).toBeTruthy();
});
