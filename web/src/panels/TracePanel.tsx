// The live trace of a scan: one row per pipeline stage with its status,
// latency, model and tokens, plus a bar drawn from `latency_ms` and the
// execution mode label from GET /api/v1/health.
//
// Only values the API sent are shown. A field that is missing (`null` or
// `undefined`) stays empty; nothing is filled in with a default, a zero or a
// guess. Status changes are announced through a polite live region, and only
// when something actually changed, so a poll that returns the same scan is
// silent.
//
// The fallback execution mode sentences mirror `ISOLATION_LABELS` in
// raksa_core/sandbox/labels.py, and the degraded reasons mirror `_DEGRADED` in
// raksa_core/report.py, so the dashboard says the same thing as the report.

import { useEffect, useId, useRef, useState } from "react";

import type { ScanResponse, StageTrace } from "../api/schema";

type StageName = StageTrace["stage"];
type StageStatus = StageTrace["status"];
type ExecutionMode = NonNullable<ScanResponse["execution_mode"]>;
type DegradedReason = NonNullable<ScanResponse["degraded_reason"]>;

/** The stages, in the order of the trace (same order as `STAGES` in the core). */
const STAGE_ORDER = [
  "recon",
  "attack",
  "remediation",
  "verification",
  "ledger",
] as const satisfies readonly StageName[];

/** Plain-language description of each stage, mirroring the pipeline in the README. */
const STAGE_HELP: Record<StageName, string> = {
  recon: "Finds routes and dangerous calls without a model.",
  attack:
    "Sends real requests to the sandbox; a planted secret in a response confirms an exploit.",
  remediation: "Proposes a patch that removes the exploit.",
  verification:
    "Runs the patch in a fresh sandbox; the exploit must fail and the requests that worked before must still work.",
  ledger: "Stores the run in the hash-chained audit log.",
};

const STATUS_DISPLAY: Record<StageStatus, { icon: string; tone: string }> = {
  PENDING: { icon: "○", tone: "text-ink-2" },
  RUNNING: { icon: "◐", tone: "text-notice" },
  COMPLETED: { icon: "✓", tone: "text-intact" },
  SKIPPED: { icon: "–", tone: "text-ink-2" },
  FAILED: { icon: "✕", tone: "text-leak" },
};

const UNKNOWN_STATUS = { icon: "?", tone: "text-ink-2" };

function statusDisplay(status: StageStatus) {
  return STATUS_DISPLAY[status] ?? UNKNOWN_STATUS;
}

const EXECUTION_MODES: Record<ExecutionMode, string> = {
  LIVE_DOCKER_SANDBOX:
    "The target ran in a local Docker container with no network, no capabilities, a read-only root filesystem, and limits on memory and processes.",
  LIVE_DAYTONA_SANDBOX:
    "The target ran in a Daytona cloud sandbox as an unprivileged user, in its own network namespace with only a loopback interface, and with limits on memory and processes.",
  DEGRADED_STATIC_ONLY:
    "The target did not run: no sandbox was used, and only the static checks apply.",
};

const DEGRADED_REASONS: Record<DegradedReason, string> = {
  UNSUPPORTED_DEPENDENCIES: "the app needs packages that the sandbox does not have",
  SANDBOX_BOOT_ERROR: "the sandbox did not start the app",
  UNSEEDABLE_DYNAMIC_CHECK: "the test secret could not be placed in the app",
  SANDBOX_UNAVAILABLE: "no sandbox was available",
  LLM_PROVIDER_ERROR: "the model provider failed",
  SCAN_TIMEOUT: "the scan ran out of time",
};

function degradedReasonText(reason: DegradedReason): string | null {
  return DEGRADED_REASONS[reason] ?? null;
}

interface TraceSnapshot {
  scanId: string | null;
  scanStatus: ScanResponse["status"] | null;
  executionMode: ExecutionMode | null;
  degradedReason: DegradedReason | null;
  stages: Record<StageName, StageStatus | null>;
}

function indexStages(scan: ScanResponse | null): Map<StageName, StageTrace> {
  const traces = new Map<StageName, StageTrace>();
  for (const trace of scan?.stages ?? []) traces.set(trace.stage, trace);
  return traces;
}

function snapshotOf(scan: ScanResponse | null): TraceSnapshot {
  const traces = indexStages(scan);
  const stages: Record<StageName, StageStatus | null> = {
    recon: null,
    attack: null,
    remediation: null,
    verification: null,
    ledger: null,
  };
  for (const stage of STAGE_ORDER) stages[stage] = traces.get(stage)?.status ?? null;
  return {
    scanId: scan?.scan_id ?? null,
    scanStatus: scan?.status ?? null,
    executionMode: scan?.execution_mode ?? null,
    degradedReason: scan?.degraded_reason ?? null,
    stages,
  };
}

function changeText(
  label: string,
  before: string | null,
  after: string | null,
): string | null {
  if (before === after) return null;
  return `${label}: ${after ?? "not reported"}.`;
}

/** One sentence per changed value, or an empty string when nothing changed. */
function describeChanges(previous: TraceSnapshot, next: TraceSnapshot): string {
  if (previous.scanId !== next.scanId) return "";
  const parts = [
    changeText("Scan status", previous.scanStatus, next.scanStatus),
    ...STAGE_ORDER.map((stage) =>
      changeText(`Stage ${stage}`, previous.stages[stage], next.stages[stage]),
    ),
    changeText("Execution mode", previous.executionMode, next.executionMode),
    changeText("Degraded reason", previous.degradedReason, next.degradedReason),
  ];
  return parts.filter((part): part is string => part !== null).join(" ");
}

/**
 * The text for the live region. It changes only when the scan changed, so
 * repeating the same status on every poll is never announced again.
 */
function useStatusAnnouncement(scan: ScanResponse | null): string {
  const [announcement, setAnnouncement] = useState("");
  const previousRef = useRef<TraceSnapshot | null>(null);

  useEffect(() => {
    const next = snapshotOf(scan);
    const previous = previousRef.current;
    previousRef.current = next;
    if (previous === null) return;
    if (previous.scanId !== next.scanId) {
      setAnnouncement("");
      return;
    }
    const message = describeChanges(previous, next);
    if (message !== "") setAnnouncement(message);
  }, [scan]);

  return announcement;
}

/** Place each timed stage one after the other, proportional to its latency. */
function timedBars(traces: Map<StageName, StageTrace>): Map<StageName, { x: number; width: number }> {
  const timed = STAGE_ORDER.map((stage) => traces.get(stage))
    .filter((trace): trace is StageTrace => trace?.latency_ms != null)
    .map((trace) => Math.max(0, trace.latency_ms as number));
  const total = timed.reduce((sum, value) => sum + value, 0);
  const unit = total > 0 ? 100 / total : 100 / Math.max(1, timed.length);
  const bars = new Map<StageName, { x: number; width: number }>();
  let offset = 0;
  for (const stage of STAGE_ORDER) {
    const latency = traces.get(stage)?.latency_ms;
    if (latency == null) continue;
    const width = Math.max(1, Math.max(0, latency) * unit);
    bars.set(stage, { x: offset, width: Math.min(width, 100 - offset) });
    offset += width;
  }
  return bars;
}

export interface TracePanelProps {
  /** The latest scan from the API, or `null` before a scan starts. */
  scan: ScanResponse | null;
  /** The sentence for `execution_mode` from GET /api/v1/health, when loaded. */
  modeLabel?: string;
}

export function TracePanel({ scan, modeLabel }: TracePanelProps) {
  const titleId = useId();
  const traces = indexStages(scan);
  const bars = timedBars(traces);
  const mode = scan?.execution_mode ?? null;
  const reason = scan?.degraded_reason ?? null;
  const description = modeLabel ?? (mode !== null ? EXECUTION_MODES[mode] : undefined);
  const reasonText = reason !== null ? degradedReasonText(reason) : null;
  const degraded = mode === "DEGRADED_STATIC_ONLY";
  const announcement = useStatusAnnouncement(scan);

  return (
    <section
      aria-labelledby={titleId}
      data-degraded={degraded ? "true" : "false"}
      className={`rounded-sm border p-4 ${
        degraded
          ? "border-notice-field bg-notice-field/30"
          : "border-line bg-sunken"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id={titleId} className="font-semibold text-ink">
          Trace
        </h2>
        {mode !== null ? (
          <span className="rounded-sm border border-line-strong px-2 py-0.5 font-mono text-xs text-ink">
            {mode}
          </span>
        ) : null}
      </div>

      {description ? (
        <p className="mt-2 text-sm leading-5 text-ink-2">{description}</p>
      ) : null}

      {degraded ? (
        <div className="mt-2 rounded-sm border border-notice-field bg-notice-field p-3 text-sm leading-5 text-ink">
          <p>
            <span aria-hidden="true">⚠</span> <strong>Degraded static-only run.</strong>
          </p>
          {reason !== null ? (
            <p className="mt-1">
              Reason: <code className="font-mono">{reason}</code>
              {reasonText !== null ? <> — {reasonText}</> : null}
            </p>
          ) : null}
        </div>
      ) : null}

      <div className="mt-3 overflow-x-auto" role="region" aria-label="Trace table" tabIndex={0}>
        <table className="w-full text-left text-sm text-ink">
          <caption className="sr-only">Pipeline stages of this scan</caption>
          <thead>
            <tr className="border-b border-line-strong">
              <th scope="col" className="py-2 pr-4 font-semibold">
                Stage
              </th>
              <th scope="col" className="py-2 pr-4 font-semibold">
                When it ran
              </th>
              <th scope="col" className="py-2 text-right font-semibold">
                Latency
              </th>
            </tr>
          </thead>
          <tbody>
            {STAGE_ORDER.map((stage) => {
              const trace = traces.get(stage);
              const status = trace?.status ?? null;
              const display = status !== null ? statusDisplay(status) : null;
              const bar = bars.get(stage);
              return (
                <tr
                  key={stage}
                  data-stage={stage}
                  className="border-b border-line align-top"
                >
                  <th scope="row" className="py-2 pr-4 font-mono font-normal">
                    <span className="text-ink">{stage}</span>
                    <span className="mt-1 block font-sans text-xs font-normal text-ink-2">
                      {STAGE_HELP[stage]}
                    </span>
                    {status !== null && display !== null ? (
                      <span className="mt-1 flex flex-wrap items-center gap-2 font-sans text-xs font-normal">
                        <span className={display.tone}>
                          <span aria-hidden="true">{display.icon}</span>{" "}
                          <span>{status}</span>
                        </span>
                        {trace?.model ? (
                          <span data-model={trace.model} className="font-mono text-ink-2">
                            {trace.model}
                          </span>
                        ) : null}
                        {trace?.input_tokens != null ? (
                          <span
                            data-input-tokens={String(trace.input_tokens)}
                            className="font-mono text-ink-2"
                          >
                            {trace.input_tokens} in
                          </span>
                        ) : null}
                        {trace?.output_tokens != null ? (
                          <span
                            data-output-tokens={String(trace.output_tokens)}
                            className="font-mono text-ink-2"
                          >
                            {trace.output_tokens} out
                          </span>
                        ) : null}
                      </span>
                    ) : null}
                    {trace?.detail ? (
                      <span className="mt-1 block break-words font-sans text-xs font-normal text-ink-2">
                        {trace.detail}
                      </span>
                    ) : null}
                  </th>
                  <td className="py-2 pr-4">
                    <div className="h-5 w-full min-w-[120px] bg-term">
                      <svg
                        viewBox="0 0 100 20"
                        preserveAspectRatio="none"
                        className="m-bar block h-5 w-full"
                        aria-hidden="true"
                        focusable="false"
                      >
                        {bar ? (
                          <rect
                            data-bar="true"
                            x={bar.x}
                            y="4"
                            width={bar.width}
                            height="12"
                            className="fill-ink"
                          />
                        ) : null}
                      </svg>
                    </div>
                  </td>
                  <td data-cell="latency" className="whitespace-nowrap py-2 text-right font-mono">
                    {trace?.latency_ms != null ? `${trace.latency_ms} ms` : null}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <p role="status" aria-live="polite" aria-atomic="true" className="sr-only">
        {announcement}
      </p>
    </section>
  );
}
