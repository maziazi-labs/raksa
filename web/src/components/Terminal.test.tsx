import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { CommandLine, DiffLine, OutputText, Terminal, TerminalFallback } from "./Terminal";

const writeText = vi.fn(async (_text: string) => undefined);

function stubClipboard() {
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
}

afterEach(() => {
  cleanup();
  writeText.mockClear();
  Reflect.deleteProperty(navigator, "clipboard");
});

test("copies the command only, without the prompt or output", async () => {
  stubClipboard();
  render(
    <Terminal label="zsh" copy={"echo hello\npwd"} outputVersion="v1.0.0">
      <CommandLine>echo hello</CommandLine>
      <OutputText>hello</OutputText>
    </Terminal>,
  );

  expect(screen.getByText("Example output from v1.0.0")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Copy" }));
  await waitFor(() => expect(writeText).toHaveBeenCalledWith("echo hello\npwd"));
  expect(writeText).toHaveBeenCalledTimes(1);
  expect(await screen.findByText("Copied")).toBeTruthy();
});

test("omits the copy button for output-only blocks", () => {
  render(
    <Terminal label="raksa / raksa gate">
      <OutputText>PASS</OutputText>
    </Terminal>,
  );
  expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
});

test("renders diff rows and the README fallback", () => {
  render(
    <>
      <DiffLine kind="remove">{"  old"}</DiffLine>
      <DiffLine kind="add">{"  new"}</DiffLine>
      <TerminalFallback message="Could not read" readmeUrl="https://example.test/readme" />
    </>,
  );

  expect(screen.getByText(/old/).textContent).toBe("-  old");
  expect(screen.getByText(/new/).textContent).toBe("+  new");
  expect(screen.getByText("Could not read")).toBeTruthy();
  expect(
    screen.getByRole("link", { name: "Read the README instead" }).getAttribute("href"),
  ).toBe("https://example.test/readme");
});
