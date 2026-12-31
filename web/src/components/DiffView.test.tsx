import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";

import patchedRaw from "../test/responses/patched.json?raw";
import patchRejectedRaw from "../test/responses/patch-rejected.json?raw";
import type { ScanResponse } from "../api/schema";
import { DiffView } from "./DiffView";

interface Recording {
  response: ScanResponse;
}

const PATCHED = (JSON.parse(patchedRaw) as Recording).response;
const PATCH_REJECTED = (JSON.parse(patchRejectedRaw) as Recording).response;

afterEach(cleanup);

test("keeps the - and + signs and colors removed and added lines with the design fields", () => {
  const { container } = render(<DiffView diff={PATCHED.unified_diff ?? ""} />);
  const lines = Array.from(container.querySelectorAll("[data-diff-line]"));
  const removed = lines.find((line) => line.textContent?.startsWith("-"));
  const added = lines.find((line) => line.textContent?.startsWith("+"));
  expect(removed?.className).toContain("bg-leak-field");
  expect(added?.className).toContain("bg-intact-field");
  expect(removed?.textContent?.startsWith("-")).toBe(true);
  expect(added?.textContent?.startsWith("+")).toBe(true);
});

test("marks an unverified diff as not verified", () => {
  const { rerender } = render(<DiffView diff={PATCH_REJECTED.unified_diff ?? ""} unverified />);
  expect(screen.getByText(/not verified/i)).toBeTruthy();
  rerender(<DiffView diff={PATCHED.unified_diff ?? ""} />);
  expect(screen.queryByText(/not verified/i)).toBeNull();
});

test("renders diff lines with <script> as text", () => {
  const diff = '--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-<script>alert(1)</script>\n+<img onerror="alert(1)">';
  const { container } = render(<DiffView diff={diff} />);
  expect(screen.getByText("-<script>alert(1)</script>")).toBeTruthy();
  expect(screen.getByText('+<img onerror="alert(1)">')).toBeTruthy();
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img")).toBeNull();
});
