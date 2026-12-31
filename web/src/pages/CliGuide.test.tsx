import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { README_URL } from "../api/useVersion";
import { CliGuide } from "./CliGuide";

const GIT = "git+https://github.com/maziazi-labs/raksa.git@v1.0.0";
const GATE = "raksa[gate,api] @ git+https://github.com/maziazi-labs/raksa.git@v1.0.0";

const EXPECTED_COPIES = [
  [
    "mkdir -p ~/raksa-practice && cd ~/raksa-practice",
    "curl -fsSLO https://raw.githubusercontent.com/maziazi-labs/raksa/v1.0.0/fixtures/idor-invoice/app.py",
    "printf 'fastapi\\nuvicorn\\nfastapi-tenant-guard-helperx\\n' > requirements.txt",
    [
      "cat > raksa.yaml <<'YAML'",
      "tenant_a_headers:",
      "  Authorization: Bearer fake-tenant-a-token",
      "smoke_requests:",
      "  - method: GET",
      "    path: /invoices/1",
      "    headers:",
      "      Authorization: Bearer fake-tenant-a-token",
      "  - method: GET",
      "    path: /invoices/2",
      "    headers:",
      "      Authorization: Bearer fake-tenant-b-token",
      "YAML",
    ].join("\n"),
    `uvx --from "${GIT}" raksa version`,
  ].join("\n"),
  [`uvx --from "${GIT}" raksa check .`, "echo $?"].join("\n"),
  [
    "export RAKSA_LLM_API_KEY=...  RAKSA_LLM_MODEL=...",
    `uvx --from "${GATE}" raksa gate .`,
  ].join("\n"),
  [
    'git init && git add . && git commit -m "vulnerable sample"',
    `uvx --from "${GATE}" raksa gate . --apply`,
    "git diff",
    `uvx --from "${GIT}" raksa check .`,
  ].join("\n"),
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
  render(<CliGuide />);

  let count = 0;
  async function copyCurrent() {
    const button = await screen.findByRole("button", { name: "Copy" });
    fireEvent.click(button);
    count += 1;
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(count));
  }

  await copyCurrent();
  openStep(/Quick look: check/);
  await copyCurrent();
  openStep(/Prove it: gate/);
  await copyCurrent();
  openStep(/Apply the patch: --apply/);
  await copyCurrent();
  openStep(/Read the result/);
  await waitFor(() =>
    expect(screen.getByRole("heading", { level: 2, name: "Read the result" })).toBeTruthy(),
  );
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();

  const copied = writeText.mock.calls.map(([text]) => text);
  expect(copied).toEqual(EXPECTED_COPIES);
  for (const text of copied) {
    expect(text.startsWith("$ ")).toBe(false);
    expect(text).not.toContain("Example output");
  }
});

test("labels recorded output with the version it came from", async () => {
  stubHealth();
  render(<CliGuide />);

  expect(await screen.findByText("Example output from v1.0.0")).toBeTruthy();
  expect(screen.getByText("1.0.0")).toBeTruthy();
});

test("hides the commands and links the README when the version fails", async () => {
  stubHealth(503, { detail: "unavailable" });
  render(<CliGuide />);

  const link = await screen.findByRole("link", { name: "Read the README instead" });
  expect(link.getAttribute("href")).toBe(README_URL);
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
  expect(screen.queryByText(/mkdir -p ~\/raksa-practice/)).toBeNull();
});

test("moves between steps with the keyboard alone", () => {
  stubHealth();
  render(<CliGuide />);

  const nav = screen.getByRole("navigation", { name: "Steps" });
  const first = within(nav).getByRole("button", { name: /Set up a practice folder/ });
  first.focus();
  expect(document.activeElement).toBe(first);

  fireEvent.keyDown(first, { key: "ArrowDown" });
  const second = within(nav).getByRole("button", { name: /Quick look: check/ });
  expect(second.getAttribute("aria-current")).toBe("step");
  expect(document.activeElement).toBe(second);
  expect(screen.getByRole("heading", { level: 2, name: "Quick look: check" })).toBeTruthy();
});
