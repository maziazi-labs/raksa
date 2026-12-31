import { expect, test } from "vitest";

import { resolveRoute } from "./router";

test("resolves #/ to Home", () => {
  expect(resolveRoute("#/")).toEqual({
    route: { id: "home", path: "/", label: "Home" },
    known: true,
  });
});

test("resolves #/playground to Playground", () => {
  expect(resolveRoute("#/playground")).toEqual({
    route: { id: "playground", path: "/playground", label: "Playground" },
    known: true,
  });
});

test("resolves #/cli to CLI", () => {
  expect(resolveRoute("#/cli")).toEqual({
    route: { id: "cli", path: "/cli", label: "CLI" },
    known: true,
  });
});

test("resolves #/mcp to MCP", () => {
  expect(resolveRoute("#/mcp")).toEqual({
    route: { id: "mcp", path: "/mcp", label: "MCP" },
    known: true,
  });
});

test("resolves #/action to GitHub Action", () => {
  expect(resolveRoute("#/action")).toEqual({
    route: { id: "action", path: "/action", label: "GitHub Action" },
    known: true,
  });
});

test("treats an empty hash as Home", () => {
  expect(resolveRoute("")).toEqual({
    route: { id: "home", path: "/", label: "Home" },
    known: true,
  });
});

test("falls back to the start page for an unknown route", () => {
  expect(resolveRoute("#/no-such-page")).toEqual({
    route: { id: "playground", path: "/playground", label: "Playground" },
    known: false,
  });
});
