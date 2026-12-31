import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { README_URL } from "../api/useVersion";
import { CliCard } from "./CliCard";

const COMMAND =
  'uvx --from "git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa check .';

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

const writeText = vi.fn(async (_text: string) => undefined);

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  writeText.mockClear();
});

test("shows the command from useVersion and copies it", async () => {
  stubHealth();
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });

  render(<CliCard />);
  expect(await screen.findByText(COMMAND)).toBeTruthy();
  expect(
    screen.getByText("Python and uv only. No LLM, no account. It gives hints, not a verdict."),
  ).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Copy" }));
  await waitFor(() => expect(writeText).toHaveBeenCalledWith(COMMAND));
  expect(await screen.findByRole("status")).toBeTruthy();
  expect(screen.getByRole("status").textContent).toBe("Copied");
});

test("shows fallback.check from the API on 429", () => {
  stubHealth();
  const fallback =
    'uvx --from "git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa check .';
  render(<CliCard title="Run it on your machine" command={fallback} />);
  expect(screen.getByRole("heading", { name: "Run it on your machine" })).toBeTruthy();
  expect(screen.getByText(fallback)).toBeTruthy();
});

test("hides the command and links to the README when the version is unavailable", async () => {
  stubHealth(503);
  render(<CliCard />);
  expect(await screen.findByText("Could not read the Raksa version (status 503).")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Read the README instead" }).getAttribute("href")).toBe(
    README_URL,
  );
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
});

test("does not show an empty fallback as a command", async () => {
  stubHealth();
  render(<CliCard command="   " />);
  expect(await screen.findByText(COMMAND)).toBeTruthy();
});
