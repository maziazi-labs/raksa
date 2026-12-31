// A unified diff of the proposed patch. Every line stays a React text node,
// so untrusted source can never inject markup into the dashboard.

export interface DiffViewProps {
  diff: string;
  /** Set when a NEEDS_HUMAN_REVIEW run produced the diff: it was not verified. */
  unverified?: boolean;
}

function lineStyle(line: string): string {
  if (line.startsWith("@@")) return "bg-sunken text-ink-2";
  if (line.startsWith("-")) return "bg-leak-field text-ink";
  if (line.startsWith("+")) return "bg-intact-field text-ink";
  return "text-ink";
}

export function DiffView({ diff, unverified = false }: DiffViewProps) {
  const lines = diff.split(/\r?\n/);
  return (
    <div className="space-y-2">
      {unverified && (
        <p
          role="status"
          className="rounded-sm border border-notice-field bg-notice-field p-2 text-sm leading-5 text-ink"
        >
          Not verified: this diff came from a NEEDS_HUMAN_REVIEW run. A person must
          review it before applying.
        </p>
      )}
      <div className="overflow-x-auto rounded-sm border border-line bg-surface">
        <pre className="font-mono text-sm leading-5">
          {lines.map((line, index) => (
            <div
              key={index}
              data-diff-line="true"
              className={`whitespace-pre-wrap break-words px-4 py-1 ${lineStyle(line)}`}
            >
              {line}
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}
