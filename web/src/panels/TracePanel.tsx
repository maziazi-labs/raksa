// The live trace of a scan: one row per pipeline stage with its status,
// latency, model and tokens, plus the execution mode badge.
//
// Only values the API sent are shown. A field that is missing (`null` or
// `undefined`) stays empty; nothing is filled in with a default, a zero or a
// guess. `DEGRADED_STATIC_ONLY` looks different from a live run and shows its
// reason. Status changes are announced through a polite live region, and only
// when something actually changed, so a poll that returns the same scan is
// silent.
//
// The execution mode sentences mirror `ISOLATION_LABELS` in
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
  PENDING: { icon: "○", tone: "text-zinc-600 dark:text-zinc-400" },
  RUNNING: { icon: "◐", tone: "text-blue-700 dark:text-blue-300" },
  COMPLETED: { icon: "✓", tone: "text-emerald-700 dark:text-emerald-300" },
  SKIPPED: { icon: "–", tone: "text-zinc-600 dark:text-zinc-400" },
  FAILED: { icon: "✕", tone: "text-red-700 dark:text-red-300" },
};

const UNKNOWN_STATUS = { icon: "?", tone: "text-zinc-600 dark:text-zinc-400" };

function statusDisplay(status: StageStatus) {
  return STATUS_DISPLAY[status] ?? UNKNOWN_STATUS;
}

const EXECUTION_MODES: Record<
  ExecutionMode,
  { tone: string; description: string }
> = {
  LIVE_DOCKER_SANDBOX: {
    tone: "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-700 dark:bg-emerald-950 dark:text-emerald-200",
    description:
      "The target ran in a local Docker container with no network, no capabilities, a read-only root filesystem, and limits on memory and processes.",
  },
  LIVE_DAYTONA_SANDBOX: {
    tone: "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-700 dark:bg-emerald-950 dark:text-emerald-200",
    description:
      "The target ran in a Daytona cloud sandbox as an unprivileged user, in its own network namespace with only a loopback interface, and with limits on memory and processes.",
  },
  DEGRADED_STATIC_ONLY: {
    tone: "border-red-300 bg-red-50 text-red-800 dark:border-red-700 dark:bg-red-950 dark:text-red-200",
    description:
      "The target did not run: no sandbox was used, and only the static checks apply.",
  },
};

const DEGRADED_REASONS: Record<DegradedReason, string> = {
  UNSUPPORTED_DEPENDENCIES: "the app needs packages that the sandbox does not have",
  SANDBOX_BOOT_ERROR: "the sandbox did not start the app",
  UNSEEDABLE_DYNAMIC_CHECK: "the test secret could not be placed in the app",
  SANDBOX_UNAVAILABLE: "no sandbox was available",
  LLM_PROVIDER_ERROR: "the model provider failed",
  SCAN_TIMEOUT: "the scan ran out of time",
};

/**
 * A mode the dashboard does not know yet (an older bundle against a newer API)
 * still renders its raw value, with a neutral tone and no invented sentence.
 */
const UNKNOWN_MODE = {
  tone: "border-zinc-300 bg-zinc-50 text-zinc-800 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200",
  description: "",
};

function executionModeInfo(mode: ExecutionMode) {
  return EXECUTION_MODES[mode] ?? UNKNOWN_MODE;
}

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

export interface TracePanelProps {
  /** The latest scan from the API, or `null` before a scan starts. */
  scan: ScanResponse | null;
}

export function TracePanel({ scan }: TracePanelProps) {
  const titleId = useId();
  const traces = indexStages(scan);
  const mode = scan?.execution_mode ?? null;
  const reason = scan?.degraded_reason ?? null;
  const modeInfo = mode !== null ? executionModeInfo(mode) : null;
  const reasonText = reason !== null ? degradedReasonText(reason) : null;
  const degraded = mode === "DEGRADED_STATIC_ONLY";
  const announcement = useStatusAnnouncement(scan);

  return (
    <section
      aria-labelledby={titleId}
      data-degraded={degraded ? "true" : "false"}
      className={`rounded-lg border p-4 ${
        degraded
          ? "border-red-300 bg-red-50/60 dark:border-red-800 dark:bg-red-950/30"
          : "border-zinc-200 dark:border-zinc-800"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id={titleId} className="font-medium">
          Trace
        </h2>
        {mode !== null && modeInfo !== null ? (
          <span
            className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${modeInfo.tone}`}
          >
            {mode}
          </span>
        ) : null}
      </div>

      {modeInfo !== null && modeInfo.description !== "" ? (
        <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">
          {modeInfo.description}
        </p>
      ) : null}

      {degraded ? (
        <div className="mt-2 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-900 dark:border-red-800 dark:bg-red-950 dark:text-red-100">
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

      <div
        className="mt-3 overflow-x-auto"
        role="region"
        aria-label="Trace table"
        tabIndex={0}
      >
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Pipeline stages of this scan</caption>
          <thead>
            <tr className="border-b border-zinc-200 dark:border-zinc-800">
              <th scope="col" className="py-2 pr-4 font-medium">
                Stage
              </th>
              <th scope="col" className="whitespace-nowrap py-2 pr-4 font-medium">
                Status
              </th>
              <th scope="col" className="whitespace-nowrap py-2 pr-4 font-medium">
                Latency
              </th>
              <th scope="col" className="whitespace-nowrap py-2 pr-4 font-medium">
                Model
              </th>
              <th scope="col" className="whitespace-nowrap py-2 pr-4 font-medium">
                Input tokens
              </th>
              <th scope="col" className="whitespace-nowrap py-2 font-medium">
                Output tokens
              </th>
            </tr>
          </thead>
          <tbody>
            {STAGE_ORDER.map((stage) => {
              const trace = traces.get(stage);
              const status = trace?.status ?? null;
              const display = status !== null ? statusDisplay(status) : null;
              return (
                <tr
                  key={stage}
                  data-stage={stage}
                  className="border-b border-zinc-100 align-top dark:border-zinc-900"
                >
                  <th scope="row" className="py-2 pr-4 font-mono font-normal">
                    {stage}
                    <span className="mt-1 block font-sans text-xs text-zinc-600 dark:text-zinc-400">
                      {STAGE_HELP[stage]}
                    </span>
                    {trace?.detail ? (
                      <span className="mt-1 block break-words font-sans text-xs text-zinc-700 dark:text-zinc-300">
                        {trace.detail}
                      </span>
                    ) : null}
                  </th>
                  <td className="py-2 pr-4">
                    {status !== null && display !== null ? (
                      <span
                        className={`inline-flex items-center gap-1 font-medium ${display.tone}`}
                      >
                        <span aria-hidden="true">{display.icon}</span>
                        <span>{status}</span>
                      </span>
                    ) : null}
                  </td>
                  <td className="whitespace-nowrap py-2 pr-4 font-mono">
                    {trace?.latency_ms != null ? `${trace.latency_ms} ms` : null}
                  </td>
                  <td className="whitespace-nowrap py-2 pr-4 font-mono">
                    {trace?.model ?? null}
                  </td>
                  <td className="whitespace-nowrap py-2 pr-4 font-mono">
                    {trace?.input_tokens != null ? trace.input_tokens : null}
                  </td>
                  <td className="whitespace-nowrap py-2 font-mono">
                    {trace?.output_tokens != null ? trace.output_tokens : null}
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
