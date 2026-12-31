// App shell: dark-only document frame, hash routes, header and footer.
import { useEffect, useRef } from "react";

import { Footer } from "./components/Footer";
import { Header } from "./components/Header";
import { Docs } from "./pages/Docs";
import { ActionGuide } from "./pages/ActionGuide";
import { CliGuide } from "./pages/CliGuide";
import { McpGuide } from "./pages/McpGuide";
import { Home } from "./pages/Home";
import { Playground } from "./pages/Playground";
import { useHashRoute, type RouteId } from "./router";

function routePage(id: RouteId) {
  if (id === "home") return <Home />;
  if (id === "cli") return <CliGuide />;
  if (id === "mcp") return <McpGuide />;
  if (id === "action") return <ActionGuide />;
  return <Playground />;
}

export function App() {
  const { route, docPath } = useHashRoute();
  const locationKey = `${route.path}\n${docPath}`;
  const previousLocation = useRef(locationKey);

  useEffect(() => {
    document.documentElement.classList.add("dark");
  }, []);

  useEffect(() => {
    if (previousLocation.current === locationKey) return;
    previousLocation.current = locationKey;
    document.getElementById("page-heading")?.focus();
  }, [locationKey]);

  return (
    <div className="flex min-h-screen flex-col bg-surface font-sans text-[15px] leading-6 text-ink">
      <a
        href="#main"
        onClick={(event) => {
          event.preventDefault();
          document.getElementById("main")?.focus();
        }}
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-10 focus:rounded-sm focus:bg-ink focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-surface"
      >
        Skip to main content
      </a>
      <Header route={route} />
      <main
        id="main"
        tabIndex={-1}
        className={`mx-auto flex w-full max-w-[1440px] flex-1 flex-col ${
          route.id === "home" || route.id === "docs" ? "" : "p-4 sm:p-6"
        }`}
      >
        {route.id === "home" ? (
          <Home />
        ) : route.id === "docs" ? (
          <Docs docPath={docPath} />
        ) : (
          <Playground />
        )}
      </main>
      <Footer />
    </div>
  );
}
