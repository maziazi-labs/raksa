import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { README_URL } from "../api/useVersion";
import { McpGuide } from "./McpGuide";

const TAG = "v1.0.0";
const GIT = `git+https://github.com/maziazi-labs/raksa.git@${TAG}`;

const CLAUDE = `claude mcp add raksa -- uvx --from \\\n    "${GIT}" \\\n    raksa mcp --workspace "$PWD"`;
const CODEX = `codex mcp add raksa -- uvx --from \\\n    "${GIT}" \\\n    raksa mcp --workspace "$PWD"`;
const MCP_SERVERS = `{
  "mcpServers": {
    "raksa": {
      "command": "uvx",
      "args": ["--from", "${GIT}",
               "raksa", "mcp", "--workspace", "/absolute/path/to/raksa-practice"]
    }
  }
}`;
const VSCODE = `{
  "servers": {
    "raksa": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--from", "${GIT}",
               "raksa", "mcp", "--workspace", "/absolute/path/to/raksa-practice"]
    }
  }
}`;

const EXPECTED_COPIES = [
  CLAUDE,
  MCP_SERVERS,
  VSCODE,
  MCP_SERVERS,
  CODEX,
  "claude mcp get raksa",
  "Check app.py and requirements.txt with Raksa. Explain the findings, but do not change code yet.",
  "Fix both, then check again with Raksa.",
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
  render(<McpGuide />);

  let count = 0;
  async function copyCurrent() {
    const button = await screen.findByRole("button", { name: "Copy" });
    fireEvent.click(button);
    count += 1;
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(count));
  }

  await copyCurrent();
  for (const editor of ["Cursor", "VS Code", "Windsurf", "Codex"]) {
    fireEvent.click(screen.getByRole("tab", { name: editor }));
    await copyCurrent();
  }
  openStep(/Check the connection/);
  await copyCurrent();
  openStep(/Ask the agent to check/);
  await copyCurrent();
  openStep(/Fix, then check again/);
  await copyCurrent();
  openStep(/How it works/);
  await waitFor(() =>
    expect(screen.getByRole("heading", { level: 2, name: "How it works" })).toBeTruthy(),
  );
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();

  const copied = writeText.mock.calls.map(([text]) => text);
  expect(copied).toEqual(EXPECTED_COPIES);
  for (const text of copied) {
    expect(text.startsWith("$ ")).toBe(false);
    expect(text.startsWith("> ")).toBe(false);
    expect(text).not.toContain("Example output");
  }
});

test("editor tabs work with the keyboard alone", async () => {
  stubHealth();
  render(<McpGuide />);
  await screen.findByRole("button", { name: "Copy" });

  const claude = screen.getByRole("tab", { name: "Claude Code" });
  expect(claude.getAttribute("aria-selected")).toBe("true");
  claude.focus();

  fireEvent.keyDown(claude, { key: "ArrowRight" });
  const cursor = screen.getByRole("tab", { name: "Cursor" });
  expect(cursor.getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(cursor);
  expect(screen.getByText(/Save as \.cursor\/mcp\.json/)).toBeTruthy();

  fireEvent.keyDown(cursor, { key: "End" });
  const codex = screen.getByRole("tab", { name: "Codex" });
  expect(codex.getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(codex);
  expect(screen.getByText(/~\/\.codex\/config\.toml/)).toBeTruthy();

  fireEvent.keyDown(codex, { key: "ArrowRight" });
  expect(screen.getByRole("tab", { name: "Claude Code" }).getAttribute("aria-selected")).toBe(
    "true",
  );
});

test("hides install commands and links the README when the version fails", async () => {
  stubHealth(503, { detail: "unavailable" });
  render(<McpGuide />);

  const link = await screen.findByRole("link", { name: "Read the README instead" });
  expect(link.getAttribute("href")).toBe(README_URL);
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
  expect(screen.queryByText(/claude mcp add raksa/)).toBeNull();
});
