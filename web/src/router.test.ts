import { expect, test } from "vitest";

import { resolveRoute } from "./router";

test("resolves #/ to Home", () => {
  expect(resolveRoute("#/")).toEqual({
    route: { id: "home", path: "/", label: "Home" },
    known: true,
    docPath: "",
  });
});

test("resolves #/playground to Playground", () => {
  expect(resolveRoute("#/playground")).toEqual({
    route: { id: "playground", path: "/playground", label: "Playground" },
    known: true,
    docPath: "",
  });
});

test("resolves #/docs to the Docs index", () => {
  expect(resolveRoute("#/docs")).toEqual({
    route: { id: "docs", path: "/docs", label: "Docs" },
    known: true,
    docPath: "",
  });
});

test("resolves #/docs/<path> to a Docs page without the .md suffix", () => {
  expect(resolveRoute("#/docs/guides/mcp")).toEqual({
    route: { id: "docs", path: "/docs", label: "Docs" },
    known: true,
    docPath: "guides/mcp",
  });
  expect(resolveRoute("#/docs/learn/verdicts/")).toEqual({
    route: { id: "docs", path: "/docs", label: "Docs" },
    known: true,
    docPath: "learn/verdicts",
  });
});

test("treats an empty hash as Home", () => {
  expect(resolveRoute("")).toEqual({
    route: { id: "home", path: "/", label: "Home" },
    known: true,
    docPath: "",
  });
});

test("falls back to the start page for an unknown route", () => {
  expect(resolveRoute("#/no-such-page")).toEqual({
    route: { id: "playground", path: "/playground", label: "Playground" },
    known: false,
    docPath: "",
  });
});
