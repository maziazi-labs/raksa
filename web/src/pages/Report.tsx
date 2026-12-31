// The report page shows the same Markdown the CLI writes and the GitHub Action
// uploads, read from GET /api/v1/scans/{scan_id}/export as plain text.

import { useEffect, useState } from "react";

import { API_BASE } from "../api/client";

export interface ReportProps {
  scanId: string;
  onBack: () => void;
}

export function Report({ scanId, onBack }: ReportProps) {
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setText(null);
    setError(null);
    void fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}/export?format=md`, {
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(`The report could not be loaded (${response.status}).`);
        return response.text();
      })
      .then(
        (body) => {
          if (!controller.signal.aborted) setText(body);
        },
        (caught: unknown) => {
          if (!controller.signal.aborted) {
            setError(caught instanceof Error ? caught.message : String(caught));
          }
        },
      );
    return () => controller.abort();
  }, [scanId]);

  return (
    <div className="space-y-4">
      <h1 id="page-heading" tabIndex={-1} className="text-2xl font-semibold leading-8 text-ink">
        raksa-report
      </h1>
      <p className="text-sm leading-5 text-ink-2">
        The same report the CLI writes with --report and the GitHub Action uploads as an artifact.
      </p>

      {error !== null ? (
        <div role="alert" className="rounded-sm border border-notice-field bg-notice-field p-4 text-ink">
          <h2 className="font-semibold">Could not load this report</h2>
          <p className="mt-1 text-sm leading-5">{error}</p>
        </div>
      ) : text === null ? (
        <p role="status" className="text-sm leading-5 text-ink-2">
          Loading the report…
        </p>
      ) : (
        <section aria-label="Report" className="rounded-sm bg-term">
          <div className="border-b border-line px-4 py-2 font-mono text-xs text-ink-2">
            report.md
          </div>
          <pre className="whitespace-pre-wrap break-words p-4 font-mono text-sm leading-6 text-ink">
            {text}
          </pre>
        </section>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex min-h-11 items-center rounded-sm border border-ink bg-ink px-4 py-2 text-sm font-semibold leading-5 text-surface hover:bg-raised hover:text-ink"
        >
          Back to the result
        </button>
        <a
          href="#/action"
          className="inline-flex min-h-11 items-center rounded-sm border border-ink px-4 py-2 text-sm font-semibold leading-5 text-ink hover:bg-raised"
        >
          Get this in CI
        </a>
      </div>
    </div>
  );
}
