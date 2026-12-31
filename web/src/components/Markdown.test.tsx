import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { Markdown } from "./Markdown";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  Reflect.deleteProperty(navigator, "clipboard");
});

test("renders GFM headings, lists, tables and inline code", () => {
  const { container } = render(
    <Markdown
      markdown={[
        "## What to do",
        "",
        "Text with **bold** and `inline`.",
        "",
        "- one",
        "- two",
        "",
        "| Result | Meaning |",
        "| --- | --- |",
        "| PASS_NO_EXPLOIT_CONFIRMED | Nothing leaked |",
        "| Something else | A plain row |",
      ].join("\n")}
      docPath="learn/verdicts"
    />,
  );
  expect(screen.getByRole("heading", { level: 2, name: "What to do" })).toBeTruthy();
  expect(screen.getByText("bold").tagName).toBe("STRONG");
  expect(screen.getByText("inline").tagName).toBe("CODE");
  expect(screen.getAllByRole("listitem").map((item) => item.textContent)).toEqual([
    "one",
    "two",
  ]);
  expect(screen.getByRole("table")).toBeTruthy();
  expect(screen.getByRole("columnheader", { name: "Meaning" })).toBeTruthy();
  const marked = screen.getByText("PASS_NO_EXPLOIT_CONFIRMED").closest("td");
  expect(marked?.querySelector('svg[aria-hidden="true"]')).not.toBeNull();
  expect(marked?.getAttribute("data-label")).toBeNull();
  const plain = screen.getByText("A plain row").closest("td");
  expect(plain?.querySelector("svg")).toBeNull();
  expect(plain?.getAttribute("data-label")).toBe("Meaning");
  expect(container.textContent).not.toContain("| --- |");
});

test("gives each verdict name in a table its mark, and only in a table", () => {
  const { container } = render(
    <Markdown
      markdown={[
        "PASS_NO_EXPLOIT_CONFIRMED in a paragraph gets no mark.",
        "",
        "| Result | Words |",
        "| --- | --- |",
        "| PASS_NO_EXPLOIT_CONFIRMED | held |",
        "| PATCHED_VERIFIED | fixed |",
        "| BLOCKED_EXPLOIT_CONFIRMED | blocked |",
        "| NEEDS_HUMAN_REVIEW | review |",
        "| ERROR_DEGRADED | failed |",
      ].join("\n")}
    />,
  );
  const marks = container.querySelectorAll("table svg[aria-hidden=\"true\"]");
  expect(marks.length).toBe(5);
  expect(container.querySelector("p svg")).toBeNull();
  for (const name of [
    "PASS_NO_EXPLOIT_CONFIRMED",
    "PATCHED_VERIFIED",
    "BLOCKED_EXPLOIT_CONFIRMED",
    "NEEDS_HUMAN_REVIEW",
    "ERROR_DEGRADED",
  ]) {
    const cell = screen.getByText(name).closest("td");
    expect(cell?.querySelector("svg")).not.toBeNull();
  }
});

test("renders script tags, raw HTML and javascript: links as harmless text", () => {
  const { container } = render(
    <Markdown
      markdown={[
        "<script>alert('x')</script>",
        "",
        "<img src=x onerror=alert(1)>",
        "",
        "[click me](javascript:alert(1))",
        "",
        "[safe](https://example.com/page)",
      ].join("\n")}
    />,
  );
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img")).toBeNull();
  expect(container.textContent).toContain("<script>alert('x')</script>");
  expect(container.textContent).toContain("<img src=x onerror=alert(1)>");
  expect(container.querySelector('a[href^="javascript:"]')).toBeNull();
  expect(screen.getByText("click me")).toBeTruthy();
  expect(screen.getByRole("link", { name: "safe" }).getAttribute("href")).toBe(
    "https://example.com/page",
  );
});

test("drops frontmatter and unknown {% %} tags while keeping their text", () => {
  const { container } = render(
    <Markdown
      markdown={[
        "---",
        "description: Not shown by the renderer",
        "title: Hidden",
        "---",
        "",
        "# Heading",
        "",
        "Before {% embed url=\"https://evil.test\" %}after the tag.",
        "",
        "{% content-ref url=\"other.md\" %}",
        "Kept text.",
        "{% endcontent-ref %}",
      ].join("\n")}
    />,
  );
  expect(container.textContent).not.toContain("Not shown by the renderer");
  expect(container.textContent).not.toContain("---");
  expect(container.textContent).not.toContain("{%");
  expect(container.textContent).not.toContain("evil.test");
  expect(container.textContent).toContain("Kept text.");
  expect(container.textContent).toMatch(/Before\s+after the tag\./);
});

test("renders GitBook hint blocks in the three styles and drops other hint styles", () => {
  const { container } = render(
    <Markdown
      markdown={[
        "{% hint style=\"info\" %}",
        "Info **body**",
        "{% endhint %}",
        "",
        "{% hint style=\"warning\" %}",
        "Warning body",
        "{% endhint %}",
        "",
        "{% hint style=\"danger\" %}",
        "Danger body",
        "{% endhint %}",
        "",
        "{% hint style=\"success\" %}",
        "Unknown hint body",
        "{% endhint %}",
      ].join("\n")}
    />,
  );
  const info = container.querySelector('[data-hint="info"]');
  const warning = container.querySelector('[data-hint="warning"]');
  const danger = container.querySelector('[data-hint="danger"]');
  expect(info?.textContent).toContain("Info body");
  expect(info?.className).toContain("bg-raised");
  expect(warning?.textContent).toContain("Warning body");
  expect(warning?.className).toContain("bg-notice-field");
  expect(danger?.textContent).toContain("Danger body");
  expect(danger?.className).toContain("bg-leak-field");
  expect(container.querySelectorAll("[data-hint]").length).toBe(3);
  expect(container.textContent).toContain("Unknown hint body");
  expect(container.textContent).not.toContain("{%");
});

test("renders fenced code as a terminal block with a copy button", async () => {
  const writeText = vi.fn(async () => {});
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText },
  });
  render(
    <Markdown markdown={"Use `raksa` first.\n\n```bash\nraksa gate .\nraksa check .\n```"} />,
  );
  expect(screen.getByText("Terminal")).toBeTruthy();
  expect(screen.getAllByRole("button", { name: "Copy" }).length).toBe(1);
  expect(screen.getByText("raksa").tagName).toBe("CODE");
  fireEvent.click(screen.getByRole("button", { name: "Copy" }));
  await waitFor(() => {
    expect(writeText).toHaveBeenCalledWith("raksa gate .\nraksa check .");
  });
  expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
});

test("reports a failed copy without throwing", async () => {
  const writeText = vi.fn(async () => {
    throw new Error("denied");
  });
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText },
  });
  render(<Markdown markdown={"```bash\nraksa check .\n```"} />);
  fireEvent.click(screen.getByRole("button", { name: "Copy" }));
  expect(await screen.findByRole("button", { name: "Copy failed" })).toBeTruthy();
});

test("rewrites relative .md links to Docs routes and leaves other links alone", () => {
  render(
    <Markdown
      markdown={[
        "[Glossary](../help/glossary.md)",
        "[Limits](limits.md#what-it-means)",
        "[Readme](../README.md)",
        "[External](https://example.com/page.md)",
        "[Anchor](#top)",
        "[File](other.html)",
      ].join("\n\n")}
      docPath="learn/verdicts"
    />,
  );
  expect(screen.getByRole("link", { name: "Glossary" }).getAttribute("href")).toBe(
    "#/docs/help/glossary",
  );
  expect(screen.getByRole("link", { name: "Limits" }).getAttribute("href")).toBe(
    "#/docs/learn/limits",
  );
  expect(screen.getByRole("link", { name: "Readme" }).getAttribute("href")).toBe(
    "#/docs/README",
  );
  expect(screen.getByRole("link", { name: "External" }).getAttribute("href")).toBe(
    "https://example.com/page.md",
  );
  expect(screen.getByRole("link", { name: "Anchor" }).getAttribute("href")).toBe("#top");
  expect(screen.getByRole("link", { name: "File" }).getAttribute("href")).toBe("other.html");
});
