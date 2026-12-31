// The running view: the five pipeline stages with their real status and the
// cloth that is woven one part at a time as the API reports stages finished.
//
// Nothing here runs on a timer except the elapsed clock and the shuttle thread
// under the active stage. The amount of cloth comes only from `stages[].status`:
// one fifth for each stage the API reports as COMPLETED. Missing details stay
// missing; the stage description is fixed text from the design, not a result.

import { useEffect, useState } from "react";

import type { ScanResponse, StageTrace } from "../api/schema";

type StageName = StageTrace["stage"];
type StageStatus = StageTrace["status"];

export const STAGE_ORDER = [
  "recon",
  "attack",
  "remediation",
  "verification",
  "ledger",
] as const satisfies readonly StageName[];

const STAGE_TEXT: Record<StageName, string> = {
  recon: "Finding routes and risky calls",
  attack: "Sending attacks in sandbox 1",
  remediation: "Waits for a proven exploit",
  verification: "Replays the attack in sandbox 2",
  ledger: "Records the result",
};

const STATUS_WORD: Record<StageStatus, string> = {
  PENDING: "waiting",
  RUNNING: "running",
  COMPLETED: "done",
  SKIPPED: "skipped",
  FAILED: "failed",
};

const CLOTH_PARTS = 5;
const CLOTH_COLS = 53;
const CLOTH_ROWS = 10;
const CELL = 16;

/** Columns woven for `finished` completed stages, from the left. */
export function wovenColumns(finished: number): number {
  const clamped = Math.max(0, Math.min(CLOTH_PARTS, finished));
  return Math.round((clamped * CLOTH_COLS) / CLOTH_PARTS);
}

export function formatElapsed(seconds: number): string {
  const whole = Math.max(0, Math.floor(seconds));
  if (whole < 60) return `${whole}s`;
  const minutes = Math.floor(whole / 60);
  const rest = whole % 60;
  return `${minutes}m ${String(rest).padStart(2, "0")}s`;
}

function indexStages(scan: ScanResponse): Map<StageName, StageTrace> {
  const traces = new Map<StageName, StageTrace>();
  for (const trace of scan.stages ?? []) traces.set(trace.stage, trace);
  return traces;
}

/** Stages the API reports as COMPLETED. Skipped and failed stages did not finish. */
export function finishedStages(scan: ScanResponse): number {
  const traces = indexStages(scan);
  let finished = 0;
  for (const stage of STAGE_ORDER) {
    if (traces.get(stage)?.status === "COMPLETED") finished += 1;
  }
  return finished;
}

function squares(cells: string[]): string {
  return cells.join(" ");
}

/**
 * The cloth: a full warp of threads, and the first `finished` fifths woven in
 * the three poleng-inspired layers. Pure SVG; `aria-hidden` because the stage
 * rows carry the status.
 */
function RunningCloth({ finished }: { finished: number }) {
  const woven = wovenColumns(finished);
  const warp: string[] = [];
  for (let c = 0; c < CLOTH_COLS; c += 1) {
    warp.push(`M${c * CELL} 0h2v${CLOTH_ROWS * CELL}h-2z`);
  }
  const light: string[] = [];
  const cross: string[] = [];
  const weaveDark: string[] = [];
  for (let c = 0; c < woven; c += 1) {
    for (let r = 0; r < CLOTH_ROWS; r += 1) {
      const square = `M${c * CELL} ${r * CELL}h${CELL}v${CELL}h-${CELL}z`;
      if (c % 2 === 0 && r % 2 === 0) light.push(square);
      else if (c % 2 === 1 && r % 2 === 1) weaveDark.push(square);
      else cross.push(square);
    }
  }
  return (
    <div className="mt-6 bg-term">
      <svg
        viewBox={`0 0 ${CLOTH_COLS * CELL} ${CLOTH_ROWS * CELL}`}
        width={CLOTH_COLS * CELL}
        height={CLOTH_ROWS * CELL}
        aria-hidden="true"
        focusable="false"
        data-finished={finished}
        data-woven-columns={woven}
        className="block h-auto w-full"
      >
        <path d={squares(warp)} className="fill-line-strong" />
        {light.length > 0 && <path d={squares(light)} className="fill-ink" />}
        {cross.length > 0 && <path d={squares(cross)} className="fill-line-strong" />}
        {weaveDark.length > 0 && <path d={squares(weaveDark)} className="fill-term" />}
      </svg>
    </div>
  );
}

export interface RunningPanelProps {
  scan: ScanResponse;
  /** Title of the chosen sample, or `null` for pasted code. */
  targetTitle?: string | null;
}

export function RunningPanel({ scan, targetTitle = null }: RunningPanelProps) {
  const [startedAt] = useState(() => Date.now());
  const [now, setNow] = useState(startedAt);
  const active = scan.status === "QUEUED" || scan.status === "RUNNING";

  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [active]);

  const traces = indexStages(scan);
  const finished = finishedStages(scan);
  const elapsed = Math.max(0, Math.floor((now - startedAt) / 1000));
  const name = targetTitle !== null && targetTitle.trim() !== "" ? targetTitle : "your file";
  const title = scan.status === "FAILED" ? "The scan failed" : `Running the gate on ${name}`;

  return (
    <section aria-labelledby="running-heading">
      <h2 id="running-heading" className="text-2xl font-semibold leading-8 text-ink">
        {title}
      </h2>
      <p className="mt-2 text-base leading-6 text-ink-2">
        The app runs in an isolated sandbox with a planted fake secret.
      </p>
      <p className="mt-1 font-mono text-sm leading-[22px] text-ink-2">
        Elapsed: {formatElapsed(elapsed)}
      </p>

      {scan.status === "QUEUED" && (
        <p role="status" className="mt-2 text-sm leading-5 text-ink">
          Waiting for a free slot.
        </p>
      )}

      <div role="region" aria-label="Trace table" className="mt-4">
        <ol aria-label="Stages" className="flex flex-col">
          {STAGE_ORDER.map((stage) => {
            const trace = traces.get(stage);
            const status: StageStatus = trace?.status ?? "PENDING";
            const detail =
              trace?.detail != null && trace.detail.trim() !== ""
                ? trace.detail
                : STAGE_TEXT[stage];
            return (
              <li
                key={stage}
                data-stage={stage}
                data-status={status}
                className="relative flex flex-col gap-1 border-b border-line py-4 sm:grid sm:grid-cols-[180px_minmax(0,1fr)_auto] sm:items-start sm:gap-4"
              >
                <span className="font-mono text-sm font-semibold leading-[22px] text-ink">
                  {stage}
                </span>
                <span className="min-w-0 break-words text-[15px] leading-6 text-ink-2">
                  {detail}
                </span>
                <span
                  className={`font-mono text-sm font-semibold leading-[22px] ${
                    status === "PENDING" ? "text-ink-2" : "text-ink"
                  }`}
                >
                  {STATUS_WORD[status] ?? status}
                </span>
                {status === "RUNNING" && (
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-x-0 bottom-0 h-0.5 overflow-hidden"
                  >
                    <span className="m-shuttle block h-full w-1/5 bg-notice" />
                  </span>
                )}
              </li>
            );
          })}
        </ol>
      </div>

      <RunningCloth finished={finished} />

      <section aria-label="Verdict" className="mt-6">
        <h3 className="text-base font-semibold leading-6 text-ink">No verdict yet</h3>
      </section>
    </section>
  );
}
