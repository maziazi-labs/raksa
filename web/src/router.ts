// A small hash router. Routes are added here as their pages land.
import { useEffect, useState } from "react";

export const ROUTES = [
  { id: "home", path: "/", label: "Home" },
  { id: "playground", path: "/playground", label: "Playground" },
  { id: "docs", path: "/docs", label: "Docs" },
  { id: "cli", path: "/cli", label: "CLI" },
  { id: "mcp", path: "/mcp", label: "MCP" },
  { id: "action", path: "/action", label: "GitHub Action" },
] as const;

export type RouteInfo = (typeof ROUTES)[number];
export type RouteId = RouteInfo["id"];

const START_ROUTE: RouteInfo = ROUTES[1];
const DOCS_ROUTE: RouteInfo = ROUTES[2];

export interface ResolvedRoute {
  route: RouteInfo;
  known: boolean;
  /** Docs page path without `.md`; empty for other routes and the Docs index. */
  docPath: string;
}

export function pathFromHash(hash: string): string {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (raw === "") return "/";
  return raw.startsWith("/") ? raw : `/${raw}`;
}

export function resolveRoute(hash: string): ResolvedRoute {
  const path = pathFromHash(hash);
  if (path === "/docs" || path === "/docs/") {
    return { route: DOCS_ROUTE, known: true, docPath: "" };
  }
  if (path.startsWith("/docs/")) {
    const docPath = path.slice("/docs/".length).replace(/\/+$/, "");
    return { route: DOCS_ROUTE, known: true, docPath };
  }
  const route = ROUTES.find((item) => item.path === path);
  return route
    ? { route, known: true, docPath: "" }
    : { route: START_ROUTE, known: false, docPath: "" };
}

export function useHashRoute(): ResolvedRoute {
  const [state, setState] = useState<ResolvedRoute>(() => resolveRoute(window.location.hash));

  useEffect(() => {
    const sync = () => {
      const next = resolveRoute(window.location.hash);
      // Unknown routes open the start page and replace the bad hash.
      if (!next.known) window.history.replaceState(null, "", `#${next.route.path}`);
      setState(next);
    };
    sync();
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);

  return state;
}
