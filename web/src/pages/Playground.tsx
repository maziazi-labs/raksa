// The playground page: wires the input panel, the running view and the result.
//
// The input panel starts a scan. A terminal answer from `POST /api/v1/scans`
// (a stored result) is shown as it is and is never polled; a `QUEUED` answer
// is polled once per second by `useScan`. The page owns the states the panels
// cannot know on their own: empty, loading, error, rate-limited and expired (a
// 404 for a scan the API no longer holds). Only text from the API is shown.

import { useEffect, useRef, useState } from "react";

import { API_BASE } from "../api/client";
import type { ScanResponse } from "../api/schema";
import { isTerminalStatus, useScan } from "../api/useScan";
import { RunningPanel } from "../panels/RunningPanel";
import { TargetPanel } from "../panels/Target";
import { TracePanel } from "../panels/TracePanel";
import { VerdictPanel } from "../panels/VerdictPanel";
import { Report } from "./Report";

type PollState = "empty" | "loading" | "rate-limited" | "expired" | "error" | "ready";

function pollState(
  activeScanId: string | null,
  storedScan: ScanResponse | null,
  scan: ScanResponse | null,
  error: string | null,
  errorStatus: number | null,
): PollState {
  if (storedScan !== null) return "ready";
  if (activeScanId === null) return "empty";
  if (error !== null) {
    if (errorStatus === 404) return "expired";
    if (errorStatus === 429) return "rate-limited";
    return "error";
  }
  if (scan === null) return "loading";
  return "ready";
}

function isNarrowViewport(): boolean {
  if (typeof window.matchMedia !== "function") return true;
  return !window.matchMedia("(min-width: 1024px)").matches;
}

export function Playground() {
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  // A scan the POST already finished (a stored result). Never polled.
  const [storedScan, setStoredScan] = useState<ScanResponse | null>(null);
  const [retryKey, setRetryKey] = useState(0);
  const [targetLabel, setTargetLabel] = useState<string | null>(null);
  const [startCount, setStartCount] = useState(0);
  const [reportOpen, setReportOpen] = useState(false);
  const [modeLabels, setModeLabels] = useState<Record<string, string>>({});
  const resultRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    void fetch(`${API_BASE}/health`, { signal: controller.signal })
      .then(async (response) => (response.ok ? (await response.json()) as {
        execution_modes?: Record<string, string>;
      } : null))
      .then(
        (body) => {
          if (!controller.signal.aborted && body?.execution_modes) {
            setModeLabels(body.execution_modes);
          }
        },
        () => {},
      );
    return () => controller.abort();
  }, []);

  const { scan: polledScan, error: polledError, errorStatus: polledErrorStatus } = useScan(
    activeScanId,
    retryKey,
  );
  const scan = storedScan ?? polledScan;
  const error = storedScan !== null ? null : polledError;
  const errorStatus = storedScan !== null ? null : polledErrorStatus;
  const state = pollState(activeScanId, storedScan, polledScan, error, errorStatus);
  // A transient polling error keeps the last scan on screen beneath the notice.
  const showScan = scan !== null && state !== "expired";
  const scanning =
    storedScan === null &&
    activeScanId !== null &&
    error === null &&
    (polledScan === null || !isTerminalStatus(polledScan.status));

  useEffect(() => {
    if (startCount === 0) return;
    if (isNarrowViewport()) resultRef.current?.focus();
  }, [startCount]);

  const handleScanStarted = (started: ScanResponse, target: string | null) => {
    setTargetLabel(target);
    setReportOpen(false);
    setRetryKey(0);
    if (isTerminalStatus(started.status)) {
      setActiveScanId(null);
      setStoredScan(started);
    } else {
      setStoredScan(null);
      setActiveScanId(started.scan_id);
    }
    setStartCount((count) => count + 1);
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
                  setStoredScan(null);
                  setTargetLabel(null);
                  document.getElementById("target-panel")?.focus();
                }
              : () => setRetryKey((key) => key + 1),
        }
      : null;

  const placeholder = (label: string, text: string, live = false) => (
    <section
      aria-label={label}
      className="rounded-sm border border-line bg-sunken p-4"
    >
      <h2 className="font-semibold text-ink">{label}</h2>
      <p
        role={live ? "status" : undefined}
        className="mt-1 text-sm leading-5 text-ink-2"
      >
        {text}
      </p>
    </section>
  );

  // Keep the running layout for QUEUED, RUNNING and FAILED even under a
  // transient polling notice, so the cloth and elapsed clock stay continuous.
  const running =
    showScan &&
    scan !== null &&
    scan.status !== "COMPLETED";
  const showResult = showScan && scan !== null && !running;

  // Clicking Run near the bottom of a tall input panel leaves the page scrolled;
  // bring the verdict back into the first viewport when the result arrives.
  useEffect(() => {
    if (showResult) document.documentElement.scrollTop = 0;
  }, [showResult, scan?.scan_id]);

  if (reportOpen && scan !== null) {
    return <Report scanId={scan.scan_id} onBack={() => setReportOpen(false)} />;
  }

  return (
    <div className="space-y-4">
      <h1
        id="page-heading"
        tabIndex={-1}
        className="text-2xl font-semibold leading-8 text-ink"
      >
        Playground
      </h1>
      {notice !== null && (
        <div
          role="alert"
          className="rounded-sm border border-notice-field bg-notice-field p-4 text-ink"
        >
          <h2 className="font-semibold">{notice.title}</h2>
          <p className="mt-1">{error}</p>
          <button
            type="button"
            onClick={notice.onClick}
            className="mt-3 inline-flex min-h-11 items-center rounded-sm border border-ink px-4 py-2 text-sm font-semibold leading-5 text-ink hover:bg-raised"
          >
            {notice.action}
          </button>
        </div>
      )}
      <div className="grid gap-6 lg:grid-cols-[520px_minmax(0,1fr)] lg:items-start">
        <div className="min-w-0">
          <TargetPanel
            scanning={scanning}
            stages={scan?.stages}
            onScanStarted={handleScanStarted}
          />
        </div>
        <div
          id="result"
          ref={resultRef}
          tabIndex={-1}
          className="min-w-0 space-y-4"
        >
          {state === "empty" && (
            <section
              aria-labelledby="how-a-scan-works"
              className="rounded-sm border border-line bg-sunken p-4"
            >
              <h2 id="how-a-scan-works" className="font-semibold text-ink">
                How a scan works
              </h2>
              <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm leading-5 text-ink-2">
                <li>
                  Pick a built-in fixture or paste a FastAPI file, then press{" "}
                  <strong className="text-ink">Run security gate</strong>.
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
          {state === "empty" || state === "loading" ? (
            <>
              {placeholder(
                "Verdict",
                state === "empty"
                  ? "No verdict yet. Pick a fixture or paste a FastAPI file to start a scan."
                  : "Loading the verdict…",
                true,
              )}
              {placeholder(
                "Trace",
                state === "empty"
                  ? "No trace yet. Pick a fixture or paste a FastAPI file to start a scan."
                  : "Loading the trace…",
                true,
              )}
            </>
          ) : running && scan !== null ? (
            <RunningPanel scan={scan} targetTitle={targetLabel} />
          ) : showResult && scan !== null ? (
            <>
              <VerdictPanel
                scan={scan}
                onOpenReport={() => setReportOpen(true)}
                onRunAgain={() => {
                  setActiveScanId(null);
                  setStoredScan(null);
                  setTargetLabel(null);
                  document.getElementById("target-panel")?.focus();
                }}
                modeLabel={scan.execution_mode ? modeLabels[scan.execution_mode] : undefined}
              />
              <TracePanel
                scan={scan}
                modeLabel={scan.execution_mode ? modeLabels[scan.execution_mode] : undefined}
              />
            </>
          ) : (
            <>
              {placeholder("Verdict", "No verdict to show.")}
              {placeholder("Trace", "No trace to show.")}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
