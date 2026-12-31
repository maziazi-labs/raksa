// HTTP proof: the normal request, the attack, and the same attack after the
// patch when the API sends `verify` exchanges. Response bodies and headers are
// untrusted: they stay in React text nodes, split only to highlight the marker.

import type { HttpTranscript, ScanResponse } from "../api/schema";
import { API_BASE } from "../api/client";
import { CANARY_MARKER, transcriptHasCanary } from "./VerdictBanner";

type Phase = HttpTranscript["phase"];

const SECTIONS: ReadonlyArray<readonly [Phase, string]> = [
  ["baseline", "Normal request"],
  ["exploit", "Attack"],
  ["verify", "Same attack after the patch"],
];

function headerLines(headers: Record<string, string> | undefined): string {
  return Object.entries(headers ?? {})
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n");
}

function highlight(body: string) {
  const parts = body.split(CANARY_MARKER);
  const nodes: React.ReactNode[] = [];
  parts.forEach((part, index) => {
    if (part !== "") nodes.push(part);
    if (index < parts.length - 1) {
      nodes.push(
        <mark key={`canary-${index}`} className="bg-canary px-1 font-semibold text-canary-ink">
          {CANARY_MARKER}
        </mark>,
      );
    }
  });
  return nodes;
}

function tile(item: HttpTranscript): { className: string; label: string } {
  if (item.phase === "baseline") {
    return { className: "bg-ash-field", label: "Normal" };
  }
  if (transcriptHasCanary(item)) {
    return { className: "bg-leak-field", label: "Leaked" };
  }
  return { className: "bg-intact-field", label: "Blocked" };
}

function Exchange({ item }: { item: HttpTranscript }) {
  const tileInfo = tile(item);
  const requestHeaders = headerLines(item.request.headers);
  const responseHeaders = headerLines(item.headers);
  return (
    <div className="flex flex-col rounded-sm bg-sunken sm:flex-row">
      <div
        data-status-tile="true"
        className={`flex w-full shrink-0 flex-col gap-0.5 p-3 sm:w-24 ${tileInfo.className}`}
      >
        <span className="font-mono text-xl font-bold leading-7 text-ink">{item.status}</span>
        <span className="text-[13px] font-medium leading-5 text-ink">{tileInfo.label}</span>
      </div>
      <div className="min-w-0 flex-1 space-y-2 p-4">
        <p className="break-words font-mono text-sm font-semibold leading-5 text-ink">
          {`${item.request.method} ${item.request.path}`}
        </p>
        {requestHeaders !== "" ? (
          <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-5 text-ink-2">
            {requestHeaders}
          </pre>
        ) : null}
        {item.body ? (
          <pre className="whitespace-pre-wrap break-words font-mono text-sm leading-5 text-ink">
            {highlight(item.body)}
          </pre>
        ) : null}
        {responseHeaders !== "" ? (
          <details className="text-xs text-ink-2">
            <summary className="inline-flex min-h-11 cursor-pointer items-center">
              Response headers
            </summary>
            <pre className="whitespace-pre-wrap break-words font-mono leading-5 text-ink-2">
              {responseHeaders}
            </pre>
          </details>
        ) : null}
      </div>
    </div>
  );
}

export interface HttpProofProps {
  scan: ScanResponse;
  onOpenReport?: () => void;
}

export function HttpProof({ scan, onOpenReport }: HttpProofProps) {
  const transcripts = scan.transcripts ?? [];
  const sections = SECTIONS.map(([phase, title]) => ({
    phase,
    title,
    items: transcripts.filter((item) => item.phase === phase),
  })).filter((section) => section.items.length > 0);

  return (
    <div className="space-y-4">
      {sections.length === 0 ? (
        <p className="text-sm leading-5 text-ink-2">No before-patch proof was recorded.</p>
      ) : (
        sections.map((section) => (
          <section key={section.phase} aria-label={section.title} className="space-y-3">
            <h3 className="text-lg font-semibold leading-7 text-ink">{section.title}</h3>
            {section.items.map((item, index) => (
              <Exchange key={index} item={item} />
            ))}
          </section>
        ))
      )}
      {onOpenReport ? (
        <button
          type="button"
          onClick={onOpenReport}
          className="inline-flex min-h-11 items-center text-sm font-medium leading-5 text-ink underline underline-offset-4 hover:text-ink-2"
        >
          Open the full report
        </button>
      ) : (
        <a
          href={`${API_BASE}/scans/${encodeURIComponent(scan.scan_id)}/export?format=md`}
          className="inline-flex min-h-11 items-center text-sm font-medium leading-5 text-ink underline underline-offset-4 hover:text-ink-2"
        >
          Open the full report
        </a>
      )}
    </div>
  );
}
