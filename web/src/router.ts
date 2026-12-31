// A small hash router. Routes are added here as their pages land.
import { useEffect, useState } from "react";

export const ROUTES = [
  { id: "home", path: "/", label: "Home" },
  { id: "playground", path: "/playground", label: "Playground" },
  { id: "cli", path: "/cli", label: "CLI" },
  { id: "mcp", path: "/mcp", label: "MCP" },
  { id: "action", path: "/action", label: "GitHub Action" },
] as const;

export type RouteInfo = (typeof ROUTES)[number];
export type RouteId = RouteInfo["id"];

const START_ROUTE: RouteInfo = ROUTES[1];

export function pathFromHash(hash: string): string {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (raw === "") return "/";
  return raw.startsWith("/") ? raw : `/${raw}`;
}

export function resolveRoute(hash: string): { route: RouteInfo; known: boolean } {
  const path = pathFromHash(hash);
  const route = ROUTES.find((item) => item.path === path);
  return route ? { route, known: true } : { route: START_ROUTE, known: false };
}

export function useHashRoute(): RouteInfo {
  const [route, setRoute] = useState<RouteInfo>(() => resolveRoute(window.location.hash).route);

  useEffect(() => {
    const sync = () => {
      const { route: next, known } = resolveRoute(window.location.hash);
      // Unknown routes open the start page and replace the bad hash.
      if (!known) window.history.replaceState(null, "", `#${next.path}`);
      setRoute(next);
    };
    sync();
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);

  return route;
}
