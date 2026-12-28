// The dashboard shell: wires the Target, Trace and Verdict panels together.
//
// A scan starts in TargetPanel; its id is polled by useScan and shared with the
// Trace and Verdict panels. The shell owns the states those panels cannot know
// about on their own: empty, loading, error, rate-limited and expired (a 404
// for a scan the API no longer holds). Only text from the API is shown; the
// shell adds no numbers or claims about the scan.

import { useEffect, useState } from "react";

import { isTerminalStatus, useScan } from "./api/useScan";
import { TargetPanel } from "./panels/Target";
import { TracePanel } from "./panels/TracePanel";
import { VerdictPanel } from "./panels/VerdictPanel";

type Theme = "light" | "dark";
type PollState = "empty" | "loading" | "rate-limited" | "expired" | "error" | "ready";

function readTheme(): Theme {
  try {
    const stored = window.localStorage.getItem("raksa-theme");
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    // Storage can be disabled; fall back to the system preference.
  }
  return typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

function pollState(
  scanId: string | null,
  scan: ReturnType<typeof useScan>["scan"],
  error: string | null,
  errorStatus: number | null,
): PollState {
  if (scanId === null) return "empty";
  if (error !== null) {
    if (errorStatus === 404) return "expired";
    if (errorStatus === 429) return "rate-limited";
    return "error";
  }
  if (scan === null) return "loading";
  return "ready";
}

function focusTarget() {
  document.getElementById("target-heading")?.focus();
}

export function App() {
  const [theme, setTheme] = useState<Theme>(readTheme);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [retryKey, setRetryKey] = useState(0);
  const { scan, error, errorStatus } = useScan(activeScanId, retryKey);
  const state = pollState(activeScanId, scan, error, errorStatus);
  // A transient polling error keeps the last scan on screen beneath the notice.
  const showScan = scan !== null && state !== "expired";
  const scanning =
    activeScanId !== null &&
    error === null &&
    (scan === null || !isTerminalStatus(scan.status));

  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle("dark", theme === "dark");
    root.style.colorScheme = theme;
  }, [theme]);

  const toggleTheme = () => {
    const next: Theme = theme === "dark" ? "light" : "dark";
    setTheme(next);
    try {
      window.localStorage.setItem("raksa-theme", next);
    } catch {
      // The scheme still applies for this visit without storage.
    }
  };

  const notice =
    state === "expired" || state === "rate-limited" || state === "error"
      ? {
          title:
            state === "expired"
              ? "This scan is no longer available"
              : state === "rate-limited"
                ? "Rate limited"
                : "Could not load this scan",
          action: state === "expired" ? "Start a new scan" : "Try again",
          onClick:
            state === "expired"
              ? () => {
                  setActiveScanId(null);
                  focusTarget();
                }
              : () => setRetryKey((key) => key + 1),
        }
      : null;

  const placeholder = (label: string, text: string) => (
    <section
      aria-label={label}
      className="h-full rounded-lg border border-zinc-300 p-4 dark:border-zinc-700"
    >
      <h2 className="font-medium">{label}</h2>
      <p
        role={state === "empty" || state === "loading" ? "status" : undefined}
        className="mt-1 text-sm text-zinc-700 dark:text-zinc-300"
      >
        {text}
      </p>
    </section>
  );

  return (
    <div className="min-h-screen bg-white text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-10 focus:rounded focus:bg-zinc-900 focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-white dark:focus:bg-zinc-100 dark:focus:text-zinc-900"
      >
        Skip to main content
      </a>
      <header className="border-b border-zinc-300 px-4 py-4 dark:border-zinc-700 sm:px-6">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold">Raksa</h1>
            <p className="text-sm text-zinc-700 dark:text-zinc-300">
              Security gate for FastAPI services
            </p>
            <p className="mt-1 max-w-3xl text-sm text-zinc-700 dark:text-zinc-300">
              Raksa attacks a FastAPI app in a sandbox, proposes a patch for a confirmed
              exploit, and proves the patch works in a fresh sandbox.
            </p>
          </div>
          <button
            type="button"
            onClick={toggleTheme}
            aria-pressed={theme === "dark"}
            className="rounded border border-zinc-500 px-3 py-2 text-sm font-medium text-zinc-900 hover:bg-zinc-100 dark:border-zinc-400 dark:text-zinc-100 dark:hover:bg-zinc-900"
          >
            Dark mode
          </button>
        </div>
      </header>
      <main
        id="main"
        tabIndex={-1}
        className="mx-auto max-w-[1440px] space-y-4 p-4 sm:p-6"
      >
        {state === "empty" && (
          <section
            aria-labelledby="how-a-scan-works"
            className="rounded-lg border border-zinc-200 bg-zinc-50 p-4 dark:border-zinc-800 dark:bg-zinc-900"
          >
            <h2 id="how-a-scan-works" className="font-medium">
              How a scan works
            </h2>
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-zinc-700 dark:text-zinc-300">
              <li>
                Pick a built-in fixture or paste a FastAPI file, then press{" "}
                <strong>Run security gate</strong>.
              </li>
              <li>
                Raksa runs five stages: recon finds routes and dangerous calls, attack sends
                real requests to a sandbox, remediation proposes a patch, verification runs
                it in a fresh sandbox, and ledger records the run.
              </li>
              <li>
                The result says what was exploited, what was fixed and how the fix was
                proven. A pass only means this run found no exploit.
              </li>
            </ol>
          </section>
        )}
        {notice !== null && (
          <div
            role="alert"
            className="rounded-lg border border-amber-600 bg-amber-50 p-4 text-amber-950 dark:border-amber-400 dark:bg-amber-950 dark:text-amber-50"
          >
            <h2 className="font-semibold">{notice.title}</h2>
            <p className="mt-1">{error}</p>
            <button
              type="button"
              onClick={notice.onClick}
              className="mt-3 rounded border border-zinc-600 px-3 py-1.5 text-sm font-medium text-zinc-900 hover:bg-zinc-100 dark:border-zinc-400 dark:text-zinc-100 dark:hover:bg-zinc-900"
            >
              {notice.action}
            </button>
          </div>
        )}
        <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-12">
          <div className="min-w-0 xl:col-span-4">
            <TargetPanel
              scanning={scanning}
              onScanStarted={(started) => setActiveScanId(started.scan_id)}
            />
          </div>
          <div className="min-w-0 xl:col-span-8">
            {showScan && scan !== null ? (
              <TracePanel scan={scan} />
            ) : (
              placeholder(
                "Trace",
                state === "empty"
                  ? "No trace yet. Pick a fixture or paste a FastAPI file to start a scan."
                  : state === "loading"
                    ? "Loading the trace…"
                    : "No trace to show.",
              )
            )}
          </div>
          <div className="min-w-0 lg:col-span-2 xl:col-span-12">
            {showScan && scan !== null ? (
              <VerdictPanel scan={scan} />
            ) : (
              placeholder(
                "Verdict",
                state === "empty"
                  ? "No verdict yet. Pick a fixture or paste a FastAPI file to start a scan."
                  : state === "loading"
                    ? "Loading the verdict…"
                    : "No verdict to show.",
              )
            )}
          </div>
        </div>
      </main>
    </div>
  );
}
