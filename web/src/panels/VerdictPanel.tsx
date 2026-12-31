// The verdict panel explains one scan in plain English: banner first, then the
// proof, the patch and the checks. Untrusted content (responses, LLM text, sink
// names, diff lines) is only ever placed in React text nodes, never in HTML.

import { useState } from "react";

import { API_BASE } from "../api/client";
import type { ScanResponse, SinkInfo } from "../api/schema";
import { DiffView } from "../components/DiffView";
import { HttpProof } from "../components/HttpProof";
import { VerdictBanner, leakProven } from "../components/VerdictBanner";
import { TracePanel } from "./TracePanel";

type OracleResult = NonNullable<ScanResponse["oracle_result"]>;

function yesNo(value: boolean): string {
  return value ? "yes" : "no";
}

function OracleChecks({ oracle }: { oracle: OracleResult }) {
  // With nothing to compare, the flag says nothing about the app (same as the report).
  const smoke =
    oracle.promoted_smoke_count > 0 ? yesNo(oracle.smoke_tests_passed) : "not checked";
  return (
    <div className="space-y-1">
      <h4 className="text-sm font-semibold leading-5 text-ink">
        Sandbox checks after the patch
      </h4>
      <ul className="list-disc space-y-1 pl-5 text-sm leading-5 text-ink-2">
        <li>{`App started: ${yesNo(oracle.boot_ok)}`}</li>
        <li>{`Health status: ${oracle.health_status}`}</li>
        <li>{`Exploit blocked: ${yesNo(oracle.exploit_blocked)}`}</li>
        <li>{`Planted secret leaked: ${yesNo(oracle.canary_leaked)}`}</li>
        <li>{`Normal requests still work: ${smoke} (${oracle.promoted_smoke_count} compared)`}</li>
        {oracle.failure_reason ? (
          <li>{`Failure reason: ${oracle.failure_reason}`}</li>
        ) : null}
      </ul>
    </div>
  );
}

function SinkList({ sinks }: { sinks: SinkInfo[] }) {
  if (sinks.length === 0) return <p className="text-sm leading-5 text-ink-2">No unresolved sinks reported.</p>;
  return (
    <ul className="list-disc space-y-1 pl-5 text-sm leading-5 text-ink-2">
      {sinks.map((sink, index) => (
        <li key={`${sink.file}:${sink.line}:${index}`}>
          <span className="font-mono text-ink">
            {sink.file}:{sink.line}
          </span>{" "}
          — <span className="font-mono text-ink">{sink.call}</span> ({sink.vuln_class}
          {sink.handler ? ` in ${sink.handler}` : ""})
        </li>
      ))}
    </ul>
  );
}

function patchedFile(diff: string): string | null {
  const match = /^\+\+\+ b\/(.+)$/m.exec(diff);
  return match?.[1]?.trim() || null;
}

export interface VerdictPanelProps {
  scan: ScanResponse;
  onOpenReport?: () => void;
  onRunAgain?: () => void;
  modeLabel?: string;
}

export function VerdictPanel({
  scan,
  onOpenReport,
  onRunAgain,
  modeLabel,
}: VerdictPanelProps) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const diff = scan.unified_diff ?? "";
  const file = patchedFile(diff);
  const verifiedPatch = scan.verdict === "PATCHED_VERIFIED" && diff !== "";
  const hasVerify = (scan.transcripts ?? []).some((item) => item.phase === "verify");
  const storedResult = scan.review_reason?.startsWith("replay:") ?? false;
  const needsProofFocus =
    scan.verdict === "NEEDS_HUMAN_REVIEW" && leakProven(scan) && !scan.impact_card;
  const exportUrl = `${API_BASE}/scans/${encodeURIComponent(scan.scan_id)}/export?format=md`;

  async function copyPatch() {
    try {
      await navigator.clipboard.writeText(diff);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  }

  return (
    <section aria-label="Verdict" className="space-y-4">
      {storedResult && (
        <div role="status" className="rounded-sm border border-ash-field bg-ash-field p-4 text-ink">
          <h3 className="font-semibold">Stored result</h3>
          <p className="mt-1 text-sm leading-5">{scan.review_reason}</p>
        </div>
      )}

      <VerdictBanner scan={scan} />

      {needsProofFocus ? (
        <>
          <HttpProof scan={scan} onOpenReport={onOpenReport} />
          <div className="space-y-2">
            <h3 className="text-lg font-semibold leading-7 text-ink">
              No patch passed the checks in time
            </h3>
            <p className="text-sm leading-6 text-ink-2">
              The leak above is proven. Raksa ran out of time before a patch held in
              sandbox 2, so it shows none. Do not merge this change.
            </p>
            {onRunAgain ? (
              <button
                type="button"
                onClick={onRunAgain}
                className="inline-flex min-h-11 items-center rounded-sm border border-ink bg-ink px-4 py-2 text-sm font-semibold leading-5 text-surface hover:bg-raised hover:text-ink"
              >
                Run again
              </button>
            ) : null}
          </div>
          {scan.oracle_result ? <OracleChecks oracle={scan.oracle_result} /> : null}
          <details className="rounded-sm border border-line bg-sunken p-4">
            <summary className="inline-flex min-h-11 cursor-pointer items-center font-semibold text-ink">
              Trace
            </summary>
            <div className="mt-2">
              <TracePanel scan={scan} modeLabel={modeLabel} />
            </div>
          </details>
        </>
      ) : (
        <>
          <section aria-labelledby="what-was-exploited-heading" className="space-y-4">
            <h3 id="what-was-exploited-heading" className="font-semibold text-ink">
              What was exploited
            </h3>
            {scan.impact_card ? (
              <div className="flex flex-col gap-2 sm:flex-row sm:gap-4">
                <span className="w-16 shrink-0 font-semibold text-ink">Risk</span>
                <p className="min-w-0 text-sm leading-6 text-ink">
                  {scan.impact_card.risk_plain_english}
                </p>
              </div>
            ) : (
              <p className="text-sm leading-5 text-ink-2">No impact card in this run.</p>
            )}
            <HttpProof scan={scan} onOpenReport={onOpenReport} />
          </section>

          <section aria-labelledby="what-was-fixed-heading" className="space-y-3">
            <h3 id="what-was-fixed-heading" className="font-semibold text-ink">
              What was fixed
            </h3>
            {diff !== "" ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h4 className="text-lg font-semibold leading-7 text-ink">
                    {verifiedPatch
                      ? `Verified patch${file ? ` for ${file}` : ""}`
                      : `Patch${file ? ` for ${file}` : ""}`}
                  </h4>
                  <button
                    type="button"
                    onClick={copyPatch}
                    className="inline-flex min-h-11 items-center rounded-sm border border-ink px-4 py-2 text-sm font-semibold leading-5 text-ink hover:bg-raised"
                  >
                    Copy Patch
                  </button>
                </div>
                <DiffView
                  diff={diff}
                  unverified={scan.verdict === "NEEDS_HUMAN_REVIEW"}
                />
                {copyState === "copied" && <p role="status" className="text-sm text-ink-2">Copied to clipboard.</p>}
                {copyState === "failed" && (
                  <p role="status" className="text-sm text-ink-2">Copy unavailable. Use Export report instead.</p>
                )}
                <a
                  href={exportUrl}
                  className="inline-flex min-h-11 items-center text-sm font-medium leading-5 text-ink underline underline-offset-4"
                >
                  Export report
                </a>
              </>
            ) : (
              <p className="text-sm leading-5 text-ink-2">No diff in this run.</p>
            )}
          </section>

          <section aria-labelledby="how-the-fix-was-proven-heading" className="space-y-3">
            <h3 id="how-the-fix-was-proven-heading" className="font-semibold text-ink">
              How the fix was proven
            </h3>
            {scan.impact_card ? (
              <dl className="space-y-2 text-sm leading-5">
                <dt className="font-semibold text-ink">What the sandbox proved</dt>
                <dd className="text-ink-2">{scan.impact_card.sandbox_proof_summary}</dd>
                <dt className="font-semibold text-ink">Why the fix is safe</dt>
                <dd className="text-ink-2">{scan.impact_card.why_fix_is_safe}</dd>
              </dl>
            ) : (
              <p className="text-sm leading-5 text-ink-2">
                No impact card was recorded, so there is no sandbox proof summary or fix-safety
                note.
              </p>
            )}
            {scan.oracle_result ? (
              <OracleChecks oracle={scan.oracle_result} />
            ) : (
              <p className="text-sm leading-5 text-ink-2">
                No sandbox check result in this run.
              </p>
            )}
            {!hasVerify && (
              <p className="text-sm leading-5 text-ink-2">
                No after-patch proof was recorded.
              </p>
            )}
          </section>

          <section aria-label="Unresolved sinks" className="space-y-2">
            <h3 className="font-semibold text-ink">Unresolved sinks</h3>
            {(scan.unresolved_sinks ?? []).length > 0 && (
              <p className="text-sm leading-5 text-ink-2">
                These flagged sinks were not attacked, so this run found nothing about them.
              </p>
            )}
            <SinkList sinks={scan.unresolved_sinks ?? []} />
          </section>
        </>
      )}
    </section>
  );
}
