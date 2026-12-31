import { act, cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

// @ts-expect-error -- Node types are not part of this browser-only tsconfig.
import { readFileSync } from "node:fs";
import { resolveRoute } from "../router";
import { Home } from "./Home";

const indexCss = readFileSync("src/index.css", "utf8");

const FACT_SOURCES = [
  [
    "45%",
    "https://www.veracode.com/resources/analyst-reports/2025-genai-code-security-report/",
  ],
  ["170 apps", "https://mattpalmer.io/posts/statement-on-CVE-2025-48757/"],
  [
    "6 to 7 months",
    "https://www.veracode.com/blog/2026-verizon-dbir-application-security/",
  ],
  ["$4.99 million", "https://www.ibm.com/reports/data-breach"],
] as const;

const CARD_LINKS: readonly (readonly [string, number])[] = [
  ["Leaks are easy to ship and slow to fix", 4],
  ["How Raksa works", 3],
  ["What Raksa looks for", 4],
  ["What you get", 3],
  ["Choose how to use it", 4],
];

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("has one h1 and heading levels that never skip", () => {
  const { container } = render(<Home />);
  const headings = [...container.querySelectorAll("h1,h2,h3,h4,h5,h6")];
  expect(headings.filter((heading) => heading.tagName === "H1")).toHaveLength(1);
  expect(headings[0]?.tagName).toBe("H1");
  expect(headings[0]?.textContent).toBe("Find the leak before someone else does");

  let previous = 0;
  for (const heading of headings) {
    const level = Number(heading.tagName.slice(1));
    expect(level).toBeLessThanOrEqual(previous + 1);
    previous = level;
  }
});

test("each number in the reason section links to its source", () => {
  render(<Home />);
  const reason = screen.getByRole("region", {
    name: "Leaks are easy to ship and slow to fix",
  });
  const links = within(reason).getAllByRole("link");
  expect(links).toHaveLength(FACT_SOURCES.length);

  for (const [number, href] of FACT_SOURCES) {
    const heading = within(reason).getByRole("heading", { name: number });
    expect(heading.closest("a")?.getAttribute("href")).toBe(href);
  }
});

test("uses the wording and limits of the sources", () => {
  render(<Home />);
  const reason = screen.getByRole("region", {
    name: "Leaks are easy to ship and slow to fix",
  });
  const text = reason.textContent ?? "";
  expect(text).toContain("of the test tasks given to AI");
  expect(text).not.toMatch(/code samples/i);
  expect(text).toContain("out of 1,645 made with one AI app builder");
  expect(text.toLowerCase()).not.toContain("lovable");
  expect(text).toContain("Veracode, quoting the 2026 Verizon DBIR");
  expect(text).toContain("global average cost of a data breach");
  expect(text).not.toContain("take security seriously");
});

test("uses plain words above What you get and promises no guarantee", () => {
  const { container } = render(<Home />);
  const sections = [...container.querySelectorAll("section")];
  const getIndex = sections.findIndex(
    (section) => section.querySelector("h2")?.textContent === "What you get",
  );
  expect(getIndex).toBeGreaterThan(0);
  const above = sections
    .slice(0, getIndex)
    .map((section) => section.textContent ?? "")
    .join(" ");
  expect(above).not.toMatch(/\b(IDOR|canary|tenant|verdict|sandbox)\b/i);
  expect(above).not.toMatch(/\balways\s+(finds|fixes|catches)\b/i);
});

test("shows the benchmark numbers from the Daytona column", () => {
  render(<Home />);
  const results = screen.getByRole("region", { name: "How well it works" });
  for (const number of ["40 of 40", "0 of 30", "39 of 40"]) {
    expect(within(results).getByRole("heading", { name: number })).toBeTruthy();
  }
  const text = results.textContent ?? "";
  expect(text).toContain("We ran Raksa 70 times on 14 sample apps that we wrote");
  expect(text).toContain("leaking runs were caught");
  expect(text).toContain("safe runs were wrongly flagged");
  expect(text).toContain("leaks got a fix that passed every test");
});

test("makes whole cards and rows links to pages that exist", () => {
  const { container } = render(<Home />);
  for (const [name, count] of CARD_LINKS) {
    const region = screen.getByRole("region", { name });
    const cards = within(region)
      .getAllByRole("link")
      .filter((link) => link.querySelector("svg") !== null);
    expect(cards, name).toHaveLength(count);
    for (const card of cards) {
      expect(card.textContent?.trim().length ?? 0).toBeGreaterThan(5);
    }
  }

  for (const link of container.querySelectorAll('a[href^="#"]')) {
    const href = link.getAttribute("href") ?? "";
    expect(resolveRoute(href).known, href).toBe(true);
  }
});

test("Choose how to use it links only to pages that exist", () => {
  render(<Home />);
  const region = screen.getByRole("region", { name: "Choose how to use it" });
  const links = within(region).getAllByRole("link");
  expect(links).toHaveLength(4);
  for (const link of links) {
    const href = link.getAttribute("href") ?? "";
    if (href.startsWith("#")) {
      expect(resolveRoute(href).known, href).toBe(true);
    } else {
      expect(href).toMatch(/^https:\/\/github\.com\/maziazi-labs\/raksa/);
    }
  }
  expect(
    within(region).getByRole("link", { name: /In your browser/ }).getAttribute("href"),
  ).toBe("#/playground");
});

test("the hero buttons open the playground and a real guide", () => {
  render(<Home />);
  const hero = screen.getByRole("region", {
    name: "Find the leak before someone else does",
  });
  const links = within(hero).getAllByRole("link");
  expect(links.map((link) => link.textContent)).toEqual([
    "See it find a leak",
    "Check my own app",
  ]);
  expect(links[0]?.getAttribute("href")).toBe("#/playground");
  expect(links[1]?.getAttribute("href")).toMatch(
    /^https:\/\/github\.com\/maziazi-labs\/raksa/,
  );
});

test("pictures are decorative and play once when 35% is on screen", () => {
  const observers: {
    callback: IntersectionObserverCallback;
    options?: IntersectionObserverInit;
  }[] = [];
  const disconnect = vi.fn();
  vi.stubGlobal(
    "IntersectionObserver",
    class {
      constructor(
        callback: IntersectionObserverCallback,
        options?: IntersectionObserverInit,
      ) {
        observers.push({ callback, options });
      }
      observe() {}
      unobserve() {}
      disconnect = disconnect;
      takeRecords() {
        return [];
      }
    },
  );

  const { container } = render(<Home />);
  const pictures = [...container.querySelectorAll(".il")];
  expect(pictures).toHaveLength(19);
  for (const picture of pictures) {
    expect(picture.getAttribute("aria-hidden")).toBe("true");
    expect(picture.className).toBe("il wait");
  }
  for (const svg of container.querySelectorAll("svg")) {
    expect(svg.closest('[aria-hidden="true"]')).not.toBeNull();
  }
  expect(observers).toHaveLength(19);
  expect(observers.every((observer) => observer.options?.threshold === 0.35)).toBe(
    true,
  );

  const first = pictures[0] as HTMLElement;
  act(() => {
    observers[0]?.callback(
      [{ isIntersecting: true } as IntersectionObserverEntry],
      {} as IntersectionObserver,
    );
  });
  expect(first.className).toBe("il");
  expect(disconnect).toHaveBeenCalled();

  const before = observers.length;
  act(() => {
    observers[0]?.callback(
      [{ isIntersecting: true } as IntersectionObserverEntry],
      {} as IntersectionObserver,
    );
  });
  expect(observers).toHaveLength(before);
  expect(first.className).toBe("il");
});

const CSS_VARS: Record<string, string> = {
  "var(--m-fast)": "160ms",
  "var(--m-base)": "280ms",
  "var(--m-slow)": "600ms",
  "var(--m-ease)": "ease",
};

function toMs(value: string): number {
  return value.endsWith("ms")
    ? Number(value.slice(0, -2))
    : Number(value.slice(0, -1)) * 1000;
}

function readIlAnimationRules() {
  const css = Object.entries(CSS_VARS).reduce(
    (text, [key, value]) => text.split(key).join(value),
    indexCss,
  );
  const animations = new Map<string, { duration: number; delay: number; iterations: number }>();
  const delays = new Map<string, number>();
  for (const match of css.matchAll(/\.il \.([a-z0-9-]+)\s*\{([^}]*)\}/g)) {
    const [, name, body] = match;
    if (!name || !body) continue;
    const shorthand = /animation:\s*([^;]+);/.exec(body)?.[1];
    if (shorthand) {
      const tokens = shorthand.split(/\s+/);
      const times = tokens
        .filter((token) => /^\d+(?:\.\d+)?m?s$/.test(token))
        .map(toMs);
      const iterations = tokens
        .filter((token) => /^\d+$/.test(token))
        .reduce((max, token) => Math.max(max, Number(token)), 1);
      animations.set(name, {
        duration: times[0] ?? 0,
        delay: times[1] ?? 0,
        iterations,
      });
    }
    const delay = /animation-delay:\s*(\d+(?:\.\d+)?m?s)/.exec(body)?.[1];
    if (delay) delays.set(name, toMs(delay));
  }
  return { animations, delays };
}

test("no picture moves for more than five seconds", () => {
  const { container } = render(<Home />);
  const { animations, delays } = readIlAnimationRules();
  const moving = [...container.querySelectorAll("svg *")].filter((element) =>
    [...element.classList].some((name) => animations.has(name)),
  );
  expect(moving.length).toBeGreaterThan(0);

  for (const element of moving) {
    const classes = [...element.classList];
    const explicitDelay = classes.reduce(
      (max, name) => Math.max(max, delays.get(name) ?? 0),
      0,
    );
    const hasDelayClass = classes.some((name) => delays.has(name));
    let end = 0;
    for (const name of classes) {
      const animation = animations.get(name);
      if (!animation) continue;
      const delay = hasDelayClass ? explicitDelay : animation.delay;
      end = Math.max(
        end,
        animation.duration * animation.iterations + delay,
      );
    }
    expect(end, element.outerHTML.slice(0, 120)).toBeLessThanOrEqual(5000);
  }
});

test("no picture moves when the reader prefers reduced motion", () => {
  const start = "@media (prefers-reduced-motion: no-preference)";
  let remaining = indexCss;
  for (;;) {
    const from = remaining.indexOf(start);
    if (from === -1) break;
    const open = remaining.indexOf("{", from);
    let depth = 0;
    let end = -1;
    for (let i = open; i < remaining.length; i += 1) {
      if (remaining[i] === "{") depth += 1;
      else if (remaining[i] === "}") {
        depth -= 1;
        if (depth === 0) {
          end = i + 1;
          break;
        }
      }
    }
    if (end === -1) break;
    remaining = remaining.slice(0, from) + remaining.slice(end);
  }
  expect(remaining).not.toMatch(/\.il\s+\.[a-z0-9-]+\s*\{[^}]*animation\s*:/);

  const reduce = /@media \(prefers-reduced-motion: reduce\)\s*\{([\s\S]*?)\n\}/.exec(
    indexCss,
  )?.[1];
  expect(reduce).toContain("animation-duration: 0.01ms !important");
  expect(reduce).toContain("animation-iteration-count: 1 !important");
});
