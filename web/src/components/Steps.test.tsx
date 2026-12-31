import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, test, vi } from "vitest";

import { EditorTabs, Steps, type EditorTab } from "./Steps";

afterEach(cleanup);

const STEPS = [
  { id: "one", title: "First step" },
  { id: "two", title: "Second step" },
  { id: "three", title: "Third step" },
];

function StepHarness({ onSelect }: { onSelect?: (id: string) => void }) {
  const [active, setActive] = useState("one");
  return (
    <Steps
      title="Guide title"
      intro="Guide intro"
      steps={STEPS}
      activeId={active}
      onSelect={(id) => {
        setActive(id);
        onSelect?.(id);
      }}
      docs={{ href: "#/docs/guide", label: "Read the guide in Docs" }}
    >
      <h2>Content for {active}</h2>
    </Steps>
  );
}

test("steps change with the keyboard alone", () => {
  const onSelect = vi.fn();
  render(<StepHarness onSelect={onSelect} />);

  const first = screen.getByRole("button", { name: /First step/ });
  const second = screen.getByRole("button", { name: /Second step/ });
  const third = screen.getByRole("button", { name: /Third step/ });
  expect(first.getAttribute("aria-current")).toBe("step");

  first.focus();
  expect(document.activeElement).toBe(first);

  fireEvent.keyDown(first, { key: "ArrowDown" });
  expect(second.getAttribute("aria-current")).toBe("step");
  expect(document.activeElement).toBe(second);
  expect(screen.getByRole("heading", { level: 2, name: "Content for two" })).toBeTruthy();

  fireEvent.keyDown(second, { key: "End" });
  expect(third.getAttribute("aria-current")).toBe("step");
  expect(document.activeElement).toBe(third);

  fireEvent.keyDown(third, { key: "Home" });
  expect(first.getAttribute("aria-current")).toBe("step");

  fireEvent.keyDown(first, { key: "ArrowUp" });
  expect(third.getAttribute("aria-current")).toBe("step");
  expect(onSelect).toHaveBeenCalled();
});

test("steps are native buttons that activate by click", () => {
  render(<StepHarness />);
  fireEvent.click(screen.getByRole("button", { name: /Third step/ }));
  expect(
    screen.getByRole("button", { name: /Third step/ }).getAttribute("aria-current"),
  ).toBe("step");
  expect(screen.getByRole("heading", { level: 2, name: "Content for three" })).toBeTruthy();
});

test("shows the docs link when the Docs route exists", () => {
  render(<StepHarness />);
  expect(
    screen.getByRole("link", { name: "Read the guide in Docs" }).getAttribute("href"),
  ).toBe("#/docs/guide");
});

function TabsHarness({ onSelect }: { onSelect?: (id: string) => void }) {
  const [active, setActive] = useState("claude");
  const tabs: EditorTab[] = [
    { id: "claude", label: "Claude Code", content: <p>Panel Claude</p> },
    { id: "cursor", label: "Cursor", content: <p>Panel Cursor</p> },
    { id: "codex", label: "Codex", content: <p>Panel Codex</p> },
  ];
  return (
    <EditorTabs
      tabs={tabs}
      activeId={active}
      onSelect={(id) => {
        setActive(id);
        onSelect?.(id);
      }}
    />
  );
}

test("editor tabs change with the keyboard alone", () => {
  const onSelect = vi.fn();
  render(<TabsHarness onSelect={onSelect} />);

  const claude = screen.getByRole("tab", { name: "Claude Code" });
  expect(claude.getAttribute("aria-selected")).toBe("true");
  expect(claude.getAttribute("tabindex")).toBe("0");
  expect(screen.getByText("Panel Claude")).toBeTruthy();

  claude.focus();
  fireEvent.keyDown(claude, { key: "ArrowRight" });

  const cursor = screen.getByRole("tab", { name: "Cursor" });
  expect(cursor.getAttribute("aria-selected")).toBe("true");
  expect(cursor.getAttribute("tabindex")).toBe("0");
  expect(claude.getAttribute("tabindex")).toBe("-1");
  expect(document.activeElement).toBe(cursor);
  expect(screen.getByText("Panel Cursor")).toBeTruthy();
  expect(screen.getByRole("tabpanel").getAttribute("aria-labelledby")).toBe(
    "editor-tab-cursor",
  );

  fireEvent.keyDown(cursor, { key: "End" });
  expect(screen.getByRole("tab", { name: "Codex" }).getAttribute("aria-selected")).toBe(
    "true",
  );

  fireEvent.keyDown(screen.getByRole("tab", { name: "Codex" }), { key: "Home" });
  expect(screen.getByRole("tab", { name: "Claude Code" }).getAttribute("aria-selected")).toBe(
    "true",
  );

  fireEvent.keyDown(screen.getByRole("tab", { name: "Claude Code" }), { key: "ArrowLeft" });
  expect(screen.getByRole("tab", { name: "Codex" }).getAttribute("aria-selected")).toBe(
    "true",
  );
  expect(onSelect).toHaveBeenCalled();
});
