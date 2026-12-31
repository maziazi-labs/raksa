import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import type { DocPage, DocsMenu } from "../api/schema";
import { Docs } from "./Docs";

const MENU: DocsMenu = {
  groups: [
    {
      title: "Start",
      pages: [{ title: "What is Raksa?", path: "README.md" }],
    },
    {
      title: "Learn",
      pages: [
        { title: "Read a verdict", path: "learn/verdicts.md" },
        { title: "What Raksa looks for", path: "learn/what-it-finds.md" },
      ],
    },
  ],
};

function page(overrides: Partial<DocPage> = {}): DocPage {
  return {
    title: "Read a verdict",
    description: "What each result means and what to do next.",
    markdown: "Every run ends with one of five results.",
    source: "github",
    fetched_at: "2026-12-31T14:05:00Z",
    ...overrides,
  };
}

const PAGES: Record<string, DocPage> = {
  "README.md": page({
    title: "What is Raksa?",
    description: "A security check for apps built with Python and FastAPI.",
    markdown: "Raksa finds out whether your app gives away data it should protect.",
  }),
  "learn/verdicts.md": page({
    markdown: [
      "Every run ends with one of five results.",
      "",
      "| Result | In plain words |",
      "| --- | --- |",
      "| PASS_NO_EXPLOIT_CONFIRMED | Nothing leaked in this run |",
      "",
      "{% hint style=\"warning\" %}",
      "A pass means this run found no leak.",
      "{% endhint %}",
      "",
      "```bash",
      "raksa gate .",
      "```",
      "",
      "[Glossary](../help/glossary.md)",
    ].join("\n"),
  }),
  "help/glossary.md": page({
    title: "Words we use",
    description: "Technical words in plain language.",
    markdown: "Words and what they mean.",
  }),
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

interface FakeServerOptions {
  menu?: () => Response | Promise<Response>;
  page?: (path: string) => Response | Promise<Response>;
}

function fakeServer(options: FakeServerOptions = {}) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/api/v1/docs") {
      return options.menu ? options.menu() : jsonResponse(MENU);
    }
    const prefix = "/api/v1/docs/";
    if (url.startsWith(prefix)) {
      const path = decodeURIComponent(url.slice(prefix.length));
      if (options.page) return options.page(path);
      const found = PAGES[path];
      return found ? jsonResponse(found) : jsonResponse({ detail: "unknown doc page" }, 404);
    }
    return jsonResponse({ detail: "not found" }, 404);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function stubPhone() {
  vi.stubGlobal(
    "matchMedia",
    vi.fn((query: string) => ({
      matches: false,
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    })),
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("renders the menu and a page from the API", async () => {
  const fetchMock = fakeServer();
  render(<Docs docPath="learn/verdicts" />);

  const heading = await screen.findByRole("heading", { level: 1, name: "Read a verdict" });
  expect(heading.id).toBe("page-heading");
  expect(heading.tabIndex).toBe(-1);
  expect(screen.getByText("What each result means and what to do next.")).toBeTruthy();

  const nav = screen.getByRole("navigation", { name: "Docs" });
  expect(within(nav).getByRole("link", { name: "What is Raksa?" }).getAttribute("href")).toBe(
    "#/docs/README",
  );
  const current = within(nav).getByRole("link", { name: "Read a verdict" });
  expect(current.getAttribute("aria-current")).toBe("page");
  expect(
    within(nav).getByRole("link", { name: "What Raksa looks for" }).getAttribute("aria-current"),
  ).toBeNull();

  expect(screen.getByText("Every run ends with one of five results.")).toBeTruthy();
  expect(screen.getByText("A pass means this run found no leak.")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Copy" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "Glossary" }).getAttribute("href")).toBe(
    "#/docs/help/glossary",
  );
  expect(screen.queryByText(/GitHub does not answer/)).toBeNull();
  expect(fetchMock.mock.calls.map(([input]) => String(input))).toContain(
    "/api/v1/docs/learn/verdicts.md",
  );
});

test("renders the first page at #/docs on a wide screen", async () => {
  const fetchMock = fakeServer();
  render(<Docs docPath="" />);
  expect(
    await screen.findByRole("heading", { level: 1, name: "What is Raksa?" }),
  ).toBeTruthy();
  expect(screen.getByText("Raksa finds out whether your app gives away data it should protect.")).toBeTruthy();
  expect(fetchMock.mock.calls.map(([input]) => String(input))).toEqual([
    "/api/v1/docs",
    "/api/v1/docs/README.md",
  ]);
});

test("turns the menu into the All pages page on a phone", async () => {
  stubPhone();
  const fetchMock = fakeServer();
  render(<Docs docPath="" />);
  expect(await screen.findByRole("heading", { level: 1, name: "All pages" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "What is Raksa?" }).getAttribute("href")).toBe(
    "#/docs/README",
  );
  expect(screen.getByRole("link", { name: "Read a verdict" }).getAttribute("href")).toBe(
    "#/docs/learn/verdicts",
  );
  expect(screen.getByText("Start")).toBeTruthy();
  expect(screen.getByText("Learn")).toBeTruthy();
  expect(fetchMock.mock.calls.map(([input]) => String(input))).toEqual(["/api/v1/docs"]);
});

test("shows the All pages link above a Docs page on a phone", async () => {
  stubPhone();
  fakeServer();
  render(<Docs docPath="learn/verdicts" />);
  expect(await screen.findByRole("heading", { level: 1, name: "Read a verdict" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "All pages" }).getAttribute("href")).toBe("#/docs");
});

test("covers a page that does not exist", async () => {
  fakeServer();
  render(<Docs docPath="learn/missing" />);
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("This page does not exist");
  const nav = screen.getByRole("navigation", { name: "Docs" });
  expect(within(nav).getByRole("link", { name: "Read a verdict" })).toBeTruthy();
  expect(screen.queryByRole("heading", { level: 1 })).toBeNull();
});

test("covers a failed request and retries on demand", async () => {
  let attempts = 0;
  fakeServer({
    page: () => {
      attempts += 1;
      return attempts === 1
        ? jsonResponse(
            { detail: "docs are unavailable; read the book at https://example.test" },
            503,
          )
        : jsonResponse(PAGES["learn/verdicts.md"] ?? page());
    },
  });
  render(<Docs docPath="learn/verdicts" />);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Could not load this page");
  expect(alert.textContent).toContain("docs are unavailable; read the book");
  fireEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Read a verdict" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(attempts).toBe(2);
});

test("covers a menu that cannot be loaded and retries on demand", async () => {
  let attempts = 0;
  fakeServer({
    menu: () => {
      attempts += 1;
      return attempts === 1
        ? jsonResponse({ detail: "docs are unavailable" }, 503)
        : jsonResponse(MENU);
    },
  });
  render(<Docs docPath="learn/verdicts" />);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Could not load the Docs");
  expect(alert.textContent).toContain("docs are unavailable");
  fireEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Read a verdict" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(attempts).toBe(2);
});

test("shows the saved-copy notice when the page comes from the cache", async () => {
  fakeServer({
    page: () =>
      jsonResponse(page({ source: "cache", markdown: "Saved body." })),
  });
  render(<Docs docPath="learn/verdicts" />);
  const notice = await screen.findByRole("status");
  expect(notice.textContent).toContain(
    "GitHub does not answer. You are reading a copy saved on 31 December 2026 at 14:05.",
  );
  const link = within(notice).getByRole("link", { name: "Read it on GitHub" });
  expect(link.getAttribute("href")).toBe(
    "https://github.com/maziazi-labs/raksa/blob/gitbook/learn/verdicts.md",
  );
  expect(screen.getByText("Saved body.")).toBeTruthy();
});

test("shows a page that was added to the menu", async () => {
  const menu: DocsMenu = {
    groups: [
      ...MENU.groups,
      {
        title: "Guides",
        pages: [{ title: "A new guide", path: "guides/new.md" }],
      },
    ],
  };
  const fetchMock = fakeServer({
    menu: () => jsonResponse(menu),
    page: (path) =>
      path === "guides/new.md"
        ? jsonResponse(
            page({
              title: "A new guide",
              description: "Fresh from the book.",
              markdown: "This page was added to the menu.",
            }),
          )
        : jsonResponse({ detail: "unknown doc page" }, 404),
  });
  render(<Docs docPath="guides/new" />);
  expect(await screen.findByRole("heading", { level: 1, name: "A new guide" })).toBeTruthy();
  const nav = screen.getByRole("navigation", { name: "Docs" });
  const link = within(nav).getByRole("link", { name: "A new guide" });
  expect(link.getAttribute("href")).toBe("#/docs/guides/new");
  expect(link.getAttribute("aria-current")).toBe("page");
  expect(screen.getByText("This page was added to the menu.")).toBeTruthy();
  expect(fetchMock.mock.calls.map(([input]) => String(input))).toContain(
    "/api/v1/docs/guides/new.md",
  );
});

test("keeps the menu visible while the next page loads", async () => {
  const pending: { release: (() => void) | null } = { release: null };
  fakeServer({
    page: (path) => {
      if (path === "learn/what-it-finds.md") {
        return new Promise<Response>((resolve) => {
          pending.release = () =>
            resolve(
              jsonResponse(
                page({
                  title: "What Raksa looks for",
                  markdown: "Four kinds of leak.",
                }),
              ),
            );
        });
      }
      return jsonResponse(PAGES[path] ?? page());
    },
  });
  const { rerender } = render(<Docs docPath="README" />);
  expect(
    await screen.findByRole("heading", { level: 1, name: "What is Raksa?" }),
  ).toBeTruthy();
  rerender(<Docs docPath="learn/what-it-finds" />);
  expect(screen.getByRole("status").textContent).toContain("Loading the page");
  expect(screen.getByRole("navigation", { name: "Docs" })).toBeTruthy();
  await waitFor(() => expect(pending.release).not.toBeNull());
  pending.release?.();
  expect(
    await screen.findByRole("heading", { level: 1, name: "What Raksa looks for" }),
  ).toBeTruthy();
});
