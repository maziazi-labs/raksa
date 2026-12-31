// The local CLI command: on 429 from `fallback.check`, and under a finished
// result from the tag in GET /api/v1/health. Never invents a version or a
// command when the API did not give one.

import { useEffect, useRef, useState } from "react";

import { useVersion } from "../api/useVersion";
import { TerminalFallback } from "./Terminal";

export const CLI_SOURCE = "git+https://github.com/maziazi-labs/raksa.git";
export const CLI_NOTE =
  "Python and uv only. No LLM, no account. It gives hints, not a verdict.";

export interface CliCardProps {
  /** Title from the design for the place this card appears. */
  title?: string;
  /** Exact command from `fallback.check` on 429. Omit to build from `useVersion`. */
  command?: string | null;
}

export function CliCard({
  title = "Run it on your machine",
  command,
}: CliCardProps) {
  const { tag, error, readmeUrl } = useVersion();
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  const explicit = command?.trim() || null;
  const resolved =
    explicit ??
    (tag === null
      ? null
      : `uvx --from "${CLI_SOURCE}@${tag}" raksa check .`);

  async function copy() {
    if (resolved === null) return;
    try {
      await navigator.clipboard.writeText(resolved);
      setCopied(true);
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }

  return (
    <section aria-label={title} className="m-up rounded-sm bg-sunken p-4">
      <div className="space-y-0.5">
        <h2 className="text-base font-semibold leading-6 text-ink">{title}</h2>
        <p className="text-sm leading-[22px] text-ink-2">{CLI_NOTE}</p>
      </div>
      <div className="mt-3">
        {resolved !== null ? (
          <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 rounded-sm bg-term px-4 py-3">
            <code className="min-w-0 flex-1 whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-sm leading-[22px] text-ink">
              {resolved}
            </code>
            <button
              type="button"
              onClick={() => void copy()}
              className="inline-flex min-h-11 shrink-0 items-center text-sm font-semibold leading-[22px] text-ink underline underline-offset-2 hover:text-ink-2"
            >
              {copied ? (
                <span role="status" className="m-toast">
                  Copied
                </span>
              ) : (
                "Copy"
              )}
            </button>
          </div>
        ) : (
          <TerminalFallback message={error} readmeUrl={readmeUrl} />
        )}
      </div>
    </section>
  );
}
