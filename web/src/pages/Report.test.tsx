import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { Report } from "./Report";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function stubFetch(body: string, status = 200) {
  const fetch = vi.fn(async () => new Response(body, { status }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

test("reads the report from GET /api/v1/scans/{id}/export and shows it as text", async () => {
  const fetch = stubFetch("PATCHED_VERIFIED\nThe patch held.\n");
  const onBack = vi.fn();
  render(<Report scanId="scan-42" onBack={onBack} />);

  await screen.findByText(/PATCHED_VERIFIED/);
  expect(fetch).toHaveBeenCalledWith(
    "/api/v1/scans/scan-42/export?format=md",
    expect.objectContaining({ signal: expect.anything() }),
  );
  expect(screen.getByRole("heading", { level: 1, name: "raksa-report" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Back to the result" }));
  expect(onBack).toHaveBeenCalledTimes(1);
});

test("renders a <script> in the exported report as text", async () => {
  stubFetch("<script>alert(1)</script>");
  const { container } = render(<Report scanId="scan-42" onBack={vi.fn()} />);
  expect(await screen.findByText("<script>alert(1)</script>")).toBeTruthy();
  expect(container.querySelector("script")).toBeNull();
});

test("shows an alert when the export could not be loaded", async () => {
  stubFetch("not found", 404);
  render(<Report scanId="scan-42" onBack={vi.fn()} />);
  expect((await screen.findByRole("alert")).textContent).toContain(
    "Could not load this report",
  );
});
