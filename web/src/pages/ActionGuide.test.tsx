import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { README_URL } from "../api/useVersion";
import { ActionGuide } from "./ActionGuide";

const YAML = [
  "name: Security gate",
  "on:",
  "  pull_request:",
  "permissions:",
  "  contents: read",
  "jobs:",
  "  raksa:",
  "    uses: maziazi-labs/raksa/.github/workflows/raksa.yml@v1.0.0",
  "    with:",
  "      path: app",
  "    secrets:",
  "      RAKSA_LLM_API_KEY: ${{ secrets.RAKSA_LLM_API_KEY }}",
  "      RAKSA_LLM_MODEL: ${{ secrets.RAKSA_LLM_MODEL }}",
  "      RAKSA_LLM_BASE_URL: ${{ secrets.RAKSA_LLM_BASE_URL }}",
].join("\n");

const EXPECTED_COPIES = [
  "gh secret set RAKSA_LLM_API_KEY\ngh secret set RAKSA_LLM_MODEL",
  YAML,
];

const writeText = vi.fn(async (_text: string) => undefined);

function stubHealth(status = 200, body: unknown = { status: "ok", version: "1.0.0" }) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      }),
    ),
  );
}

function stubClipboard() {
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
}

function openStep(name: RegExp) {
  const nav = screen.getByRole("navigation", { name: "Steps" });
  fireEvent.click(within(nav).getByRole("button", { name }));
}

afterEach(() => {
  cleanup();
  writeText.mockClear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  Reflect.deleteProperty(navigator, "clipboard");
});

test("copies every command without the prompt or output", async () => {
  stubHealth();
  stubClipboard();
  render(<ActionGuide />);

  let count = 0;
  async function copyCurrent() {
    const button = await screen.findByRole("button", { name: "Copy" });
    fireEvent.click(button);
    count += 1;
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(count));
  }

  await copyCurrent();
  openStep(/Add the workflow/);
  await copyCurrent();
  openStep(/Open a pull request/);
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
  openStep(/Read a red check/);
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
  openStep(/Apply the patch, go green/);
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();

  const copied = writeText.mock.calls.map(([text]) => text);
  expect(copied).toEqual(EXPECTED_COPIES);
  for (const text of copied) {
    expect(text.startsWith("$ ")).toBe(false);
    expect(text).not.toContain("Example output");
  }
});

test("the merge button moves from ready to merged", async () => {
  stubHealth();
  render(<ActionGuide />);
  await screen.findByRole("button", { name: "Copy" });

  openStep(/Apply the patch, go green/);
  expect(
    screen.getByRole("heading", { level: 2, name: "Apply the patch, go green" }),
  ).toBeTruthy();
  expect(screen.getByRole("heading", { level: 3, name: "Ready to merge" })).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Merge pull request" }));
  expect(
    screen.getByRole("heading", { level: 2, name: "The change is merged" }),
  ).toBeTruthy();
  expect(screen.getByRole("heading", { level: 3, name: "Merged" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Merge pull request" })).toBeNull();
});

test("labels recorded output with the version it came from", async () => {
  stubHealth();
  render(<ActionGuide />);
  await screen.findByRole("button", { name: "Copy" });

  openStep(/Read a red check/);
  expect(screen.getByText("Example output from v1.0.0")).toBeTruthy();
  expect(screen.getByText("Process completed with exit code 1.")).toBeTruthy();

  openStep(/Apply the patch, go green/);
  expect(screen.getByText("Example output from v1.0.0")).toBeTruthy();
  expect(screen.getByText("PASS: no exploit was confirmed in this run.")).toBeTruthy();
});

test("hides the workflow and links the README when the version fails", async () => {
  stubHealth(503, { detail: "unavailable" });
  render(<ActionGuide />);

  openStep(/Add the workflow/);
  const link = await screen.findByRole("link", { name: "Read the README instead" });
  expect(link.getAttribute("href")).toBe(README_URL);
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
  expect(screen.queryByText(/uses: maziazi-labs\/raksa/)).toBeNull();
});
