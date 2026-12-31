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
