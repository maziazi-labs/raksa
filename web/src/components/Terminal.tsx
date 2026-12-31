// Terminal block for guide commands and recorded output.
import { useEffect, useRef, useState, type ReactNode } from "react";

export interface TerminalProps {
  /** Name in the top bar, for example "zsh" or ".cursor/mcp.json". */
  label: string;
  /** Exact command text the Copy button writes. Omit for output-only blocks. */
  copy?: string;
  /** Recorded version shown next to the Copy button, for example "v1.0.0". */
  outputVersion?: string;
  children: ReactNode;
}

const MONO = "font-mono text-sm leading-[22px]";

export function Terminal({ label, copy, outputVersion, children }: TerminalProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  async function handleCopy() {
    if (copy === undefined) return;
    try {
      await navigator.clipboard.writeText(copy);
      setCopied(true);
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="min-w-0 overflow-hidden rounded-sm border border-line bg-term">
      <div className="flex flex-wrap items-center justify-between gap-x-4 bg-term-2 px-4">
        <p className="py-2 font-mono text-[13px] leading-5 text-ink-2">{label}</p>
        <div className="flex flex-wrap items-center gap-x-4">
          {outputVersion !== undefined ? (
            <p className="py-2 font-sans text-[13px] leading-5 text-ink-2">
              Example output from {outputVersion}
            </p>
          ) : null}
          {copy !== undefined ? (
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex min-h-11 items-center font-sans text-sm font-semibold leading-[22px] text-ink underline underline-offset-2 hover:text-ink-2"
            >
              {copied ? (
                <span role="status" className="m-toast">
                  Copied
                </span>
              ) : (
                "Copy"
              )}
            </button>
          ) : null}
        </div>
      </div>
      <div className="flex min-w-0 flex-col gap-1 p-4">{children}</div>
    </div>
  );
}

/** The prompt and command line. Only the text inside `children` is copied. */
export function CommandLine({
  prompt = "$",
  children,
}: {
  prompt?: "$" | ">";
  children: ReactNode;
}) {
  return (
    <p className={`${MONO} m-line whitespace-pre-wrap [overflow-wrap:anywhere] font-semibold text-ink`}>
      <span className="text-ink-2">{prompt} </span>
      {children}
    </p>
  );
}

const TONES = {
  dim: "text-ink-2",
  intact: "text-term-intact",
  leak: "text-term-leak",
  notice: "text-term-notice",
  ink: "text-ink",
} as const;

export type OutputTone = keyof typeof TONES;

export function OutputText({
  tone = "dim",
  className = "",
  children,
}: {
  tone?: OutputTone;
  className?: string;
  children: ReactNode;
}) {
  return (
    <p
      className={`${MONO} m-up whitespace-pre-wrap [overflow-wrap:anywhere] ${TONES[tone]} ${className}`}
    >
      {children}
    </p>
  );
}

/** A diff line from terminal output: the sign is kept, the row carries its dye. */
export function DiffLine({
  kind,
  children,
}: {
  kind: "add" | "remove";
  children: string;
}) {
  return (
    <p
      className={`${MONO} m-wipe whitespace-pre-wrap [overflow-wrap:anywhere] px-2 py-0.5 text-ink ${
        kind === "add" ? "bg-intact-field" : "bg-leak-field"
      }`}
    >
      {`${kind === "add" ? "+" : "-"}${children}`}
    </p>
  );
}

/** Shown instead of a versioned install command when the version is unavailable. */
export function TerminalFallback({
  message,
  readmeUrl,
}: {
  message?: string | null;
  readmeUrl: string;
}) {
  return (
    <div className="rounded-sm border border-line bg-term p-4 text-sm leading-[22px] text-ink-2">
      <p>{message ?? "The Raksa version is not available yet."}</p>
      <p className="mt-1">
        <a
          href={readmeUrl}
          className="inline-flex min-h-11 items-center font-semibold text-ink underline underline-offset-2 hover:text-ink-2"
        >
          Read the README instead
        </a>
      </p>
    </div>
  );
}
