// The verdict panel explains one scan in plain English.
//
// Untrusted content (responses, LLM text, sink names, diff lines) is only ever
// placed in React text nodes — never in HTML — so `<img onerror>` in a response
// stays visible as text instead of executing.

import { useState } from "react";

import { API_BASE } from "../api/client";
import type { HttpTranscript, ScanResponse, SinkInfo } from "../api/schema";
import { DiffView } from "../components/DiffView";

type Verdict = NonNullable<ScanResponse["verdict"]>;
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
      <h4 className="text-sm font-medium">Sandbox checks after the patch</h4>
      <ul className="list-disc space-y-1 pl-5 text-sm">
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

interface VerdictInfo {
  title: string;
  words: string;
  /** Distinct shape as well as a distinct color, so color is never the only cue. */
  icon: string;
  badge: string;
}

const VERDICTS: Record<Verdict, VerdictInfo> = {
  PASS_NO_EXPLOIT_CONFIRMED: {
    title: "No exploit confirmed",
    words: "No exploit was confirmed in this run.",
    icon: "✓",
    badge: "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-100",
  },
  BLOCKED_EXPLOIT_CONFIRMED: {
    title: "Exploit confirmed — do not merge",
    words: "An exploit was confirmed in the sandbox. Do not merge this change.",
    icon: "✕",
    badge: "border-rose-300 bg-rose-50 text-rose-900 dark:border-rose-700 dark:bg-rose-950/50 dark:text-rose-100",
  },
  PATCHED_VERIFIED: {
    title: "Patch verified",
    words: "An exploit was confirmed, and it no longer worked after the patch.",
    icon: "★",
    badge: "border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-700 dark:bg-sky-950/50 dark:text-sky-100",
  },
  NEEDS_HUMAN_REVIEW: {
    title: "Needs human review",
    words: "This run could not decide. A person must review the change.",
    icon: "?",
    badge: "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-100",
  },
  ERROR_DEGRADED: {
    title: "Checks did not finish",
    words: "The checks did not finish. This is not a pass.",
    icon: "!",
    badge: "border-orange-300 bg-orange-50 text-orange-900 dark:border-orange-700 dark:bg-orange-950/50 dark:text-orange-100",
  },
};

const NO_VERDICT: VerdictInfo = {
  title: "No verdict yet",
  words: "The scan has not produced a verdict yet.",
  icon: "…",
  badge: "border-zinc-300 bg-zinc-50 text-zinc-900 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100",
};

const PHASE_LABEL: Record<HttpTranscript["phase"], string> = {
  baseline: "Baseline request",
  exploit: "Attack request",
  verify: "Verification request",
};

function headerText(headers: Record<string, string> | undefined): string {
  return headers
    ? Object.entries(headers)
        .map(([name, value]) => `${name}: ${value}`)
        .join("\n")
    : "";
}

function Transcript({ item }: { item: HttpTranscript }) {
  const headers = headerText(item.headers);
  return (
    <article className="rounded border border-zinc-200 p-3 dark:border-zinc-800">
      <p className="text-xs text-zinc-600 dark:text-zinc-400">{PHASE_LABEL[item.phase]}</p>
      <p className="font-medium">
        {item.request.method} {item.request.path}
      </p>
      <p className="text-sm">Status: {item.status}</p>
      {headers !== "" && (
        <details className="mt-2 text-xs">
          <summary className="cursor-pointer">Response headers</summary>
          <pre className="mt-1 whitespace-pre-wrap break-words">{headers}</pre>
        </details>
      )}
      <pre className="mt-2 whitespace-pre-wrap break-words rounded bg-zinc-50 p-2 text-xs dark:bg-zinc-900">
        {item.body ?? ""}
      </pre>
    </article>
  );
}

function SinkList({ sinks }: { sinks: SinkInfo[] }) {
  if (sinks.length === 0) return <p className="text-sm">No unresolved sinks reported.</p>;
  return (
    <ul className="list-disc space-y-1 pl-5 text-sm">
      {sinks.map((sink, index) => (
        <li key={`${sink.file}:${sink.line}:${index}`}>
          <span className="font-mono">
            {sink.file}:{sink.line}
          </span>{" "}
          — <span className="font-mono">{sink.call}</span> ({sink.vuln_class}
          {sink.handler ? ` in ${sink.handler}` : ""})
        </li>
      ))}
    </ul>
  );
}

function transcriptText(item: HttpTranscript): string {
  const headers = headerText(item.headers);
  return [
    `${PHASE_LABEL[item.phase]}: ${item.request.method} ${item.request.path}`,
    `Status: ${item.status}`,
    headers === "" ? null : headers,
    item.body ?? "",
  ]
    .filter((part): part is string => part !== null)
    .join("\n");
}

function plainTextReport(scan: ScanResponse, info: VerdictInfo): string {
  const parts = [
    `${info.title} (${scan.verdict ?? "NO_VERDICT"})`,
    info.words,
  ];
  if (scan.degraded_reason) parts.push(`Degraded reason: ${scan.degraded_reason}`);
  if (scan.review_reason) parts.push(`Review reason: ${scan.review_reason}`);
  if (scan.impact_card) {
    parts.push(
      "Impact card:",
      `Risk in plain English: ${scan.impact_card.risk_plain_english}`,
      `What the sandbox proved: ${scan.impact_card.sandbox_proof_summary}`,
      `Why the fix is safe: ${scan.impact_card.why_fix_is_safe}`,
    );
  }
  const before = (scan.transcripts ?? []).filter(
    (item) => item.phase === "baseline" || item.phase === "exploit",
  );
  const after = (scan.transcripts ?? []).filter((item) => item.phase === "verify");
  parts.push("Proof before the patch:", ...before.map(transcriptText));
  parts.push("Proof after the patch:", ...after.map(transcriptText));
  parts.push(
    "Unresolved sinks:",
    ...(scan.unresolved_sinks ?? []).map(
      (sink) => `${sink.file}:${sink.line} ${sink.call} (${sink.vuln_class})`,
    ),
  );
  if (scan.unified_diff) parts.push("Diff:", scan.unified_diff);
  return parts.join("\n") + "\n";
}

export interface VerdictPanelProps {
  scan: ScanResponse;
}

export function VerdictPanel({ scan }: VerdictPanelProps) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const info = scan.verdict ? VERDICTS[scan.verdict] : NO_VERDICT;
  const transcripts = scan.transcripts ?? [];
  const before = transcripts.filter(
    (item) => item.phase === "baseline" || item.phase === "exploit",
  );
  const after = transcripts.filter((item) => item.phase === "verify");
  const exportUrl = (format: "md" | "json") =>
    `${API_BASE}/scans/${encodeURIComponent(scan.scan_id)}/export?format=${format}`;

  async function copyReport() {
    try {
      await navigator.clipboard.writeText(plainTextReport(scan, info));
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  }

  return (
    <section aria-label="Verdict" className="space-y-6">
      <div className={`flex items-center gap-3 rounded-lg border p-4 ${info.badge}`}>
        <span
          data-testid="verdict-icon"
          aria-hidden="true"
          className={`inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border text-lg font-bold ${info.badge}`}
        >
          {info.icon}
        </span>
        <div>
          <h3 className="font-semibold">{info.title}</h3>
          <p className="text-sm">{info.words}</p>
        </div>
      </div>

      {scan.degraded_reason && (
        <p className="text-sm text-zinc-600 dark:text-zinc-400">
          Degraded reason: {scan.degraded_reason}
        </p>
      )}
      {scan.review_reason && (
        <p className="text-sm text-zinc-600 dark:text-zinc-400">
          Review reason: {scan.review_reason}
        </p>
      )}

      <div className="flex flex-wrap items-center gap-3 text-sm">
        <button
          type="button"
          onClick={copyReport}
          className="rounded border border-zinc-300 px-3 py-1 hover:bg-zinc-50 dark:border-zinc-700 dark:hover:bg-zinc-900"
        >
          Copy report
        </button>
        <a href={exportUrl("md")} className="underline">
          Export Markdown
        </a>
        <a href={exportUrl("json")} className="underline">
          Export JSON
        </a>
        {copyState === "copied" && <span role="status">Copied to clipboard.</span>}
        {copyState === "failed" && (
          <span role="status">Copy unavailable. Use Export instead.</span>
        )}
      </div>

      <section aria-labelledby="what-was-exploited-heading" className="space-y-3">
        <h3 id="what-was-exploited-heading" className="font-medium">
          What was exploited
        </h3>
        {scan.impact_card ? (
          <div>
            <h4 className="text-sm font-medium">Risk in plain English</h4>
            <p className="text-sm">{scan.impact_card.risk_plain_english}</p>
          </div>
        ) : (
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            No impact card in this run.
          </p>
        )}
        <div className="space-y-2">
          <h4 className="text-sm font-medium">Before the patch</h4>
          {before.length > 0 ? (
            before.map((item, index) => <Transcript key={index} item={item} />)
          ) : (
            <p className="text-sm text-zinc-600 dark:text-zinc-400">
              No before-patch proof was recorded.
            </p>
          )}
        </div>
      </section>

      <section aria-labelledby="what-was-fixed-heading" className="space-y-2">
        <h3 id="what-was-fixed-heading" className="font-medium">
          What was fixed
        </h3>
        {scan.unified_diff ? (
          <>
            <h4 className="text-sm font-medium">Side-by-side diff</h4>
            <DiffView
              diff={scan.unified_diff}
              unverified={scan.verdict === "NEEDS_HUMAN_REVIEW"}
            />
          </>
        ) : (
          <p className="text-sm text-zinc-600 dark:text-zinc-400">No diff in this run.</p>
        )}
      </section>

      <section aria-labelledby="how-the-fix-was-proven-heading" className="space-y-3">
        <h3 id="how-the-fix-was-proven-heading" className="font-medium">
          How the fix was proven
        </h3>
        {scan.impact_card ? (
          <dl className="space-y-2 text-sm">
            <dt className="font-medium">What the sandbox proved</dt>
            <dd>{scan.impact_card.sandbox_proof_summary}</dd>
            <dt className="font-medium">Why the fix is safe</dt>
            <dd>{scan.impact_card.why_fix_is_safe}</dd>
          </dl>
        ) : (
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            No impact card was recorded, so there is no sandbox proof summary or fix-safety
            note.
          </p>
        )}
        {scan.oracle_result ? (
          <OracleChecks oracle={scan.oracle_result} />
        ) : (
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            No sandbox check result in this run.
          </p>
        )}
        <div className="space-y-2">
          <h4 className="text-sm font-medium">After the patch</h4>
          {after.length > 0 ? (
            after.map((item, index) => <Transcript key={index} item={item} />)
          ) : (
            <p className="text-sm text-zinc-600 dark:text-zinc-400">
              No after-patch proof was recorded.
            </p>
          )}
        </div>
      </section>

      <section aria-label="Unresolved sinks" className="space-y-2">
        <h3 className="font-medium">Unresolved sinks</h3>
        {(scan.unresolved_sinks ?? []).length > 0 && (
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            These flagged sinks were not attacked, so this run found nothing about them.
          </p>
        )}
        <SinkList sinks={scan.unresolved_sinks ?? []} />
      </section>
    </section>
  );
}
