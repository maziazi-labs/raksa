// A side-by-side view of a unified diff. All content is rendered as text nodes,
// never as HTML, so untrusted source can never inject markup into the dashboard.

export interface DiffViewProps {
  diff: string;
  /** Set when a NEEDS_HUMAN_REVIEW run produced the diff: it was not verified. */
  unverified?: boolean;
}

interface DiffRow {
  oldLine: string | null;
  newLine: string | null;
  oldChanged: boolean;
  newChanged: boolean;
}

/** Pair contiguous removals with additions so each change reads left-to-right. */
function parseDiff(diff: string): DiffRow[] {
  const rows: DiffRow[] = [];
  let removed: string[] = [];
  let added: string[] = [];

  const flush = () => {
    const count = Math.max(removed.length, added.length);
    for (let i = 0; i < count; i += 1) {
      const oldLine = removed[i] ?? null;
      const newLine = added[i] ?? null;
      rows.push({
        oldLine,
        newLine,
        oldChanged: oldLine !== null,
        newChanged: newLine !== null,
      });
    }
    removed = [];
    added = [];
  };

  let inHunk = false;
  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith("@@")) {
      flush();
      inHunk = true;
      continue;
    }
    if (!inHunk || line.startsWith("\\")) continue;
    if (line.startsWith("-")) {
      removed.push(line.slice(1));
    } else if (line.startsWith("+")) {
      added.push(line.slice(1));
    } else if (line.startsWith(" ")) {
      flush();
      rows.push({
        oldLine: line.slice(1),
        newLine: line.slice(1),
        oldChanged: false,
        newChanged: false,
      });
    } else {
      // Anything else inside a hunk (e.g. a trailing empty line) carries no code.
      flush();
    }
  }
  flush();
  return rows;
}

type CellKind = "unchanged" | "removed" | "added";

function cellClass(kind: CellKind): string {
  if (kind === "removed") {
    return "bg-rose-50 text-rose-900 dark:bg-rose-950/50 dark:text-rose-100";
  }
  if (kind === "added") {
    return "bg-emerald-50 text-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-100";
  }
  return "text-zinc-700 dark:text-zinc-300";
}

export function DiffView({ diff, unverified = false }: DiffViewProps) {
  const rows = parseDiff(diff);

  return (
    <div className="space-y-2">
      {unverified && (
        <p
          role="status"
          className="rounded border border-amber-300 bg-amber-50 p-2 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-100"
        >
          Not verified: this diff came from a NEEDS_HUMAN_REVIEW run. A person must
          review it before applying.
        </p>
      )}
      {rows.length === 0 ? (
        <pre className="whitespace-pre-wrap break-words rounded border border-zinc-200 p-3 font-mono text-xs dark:border-zinc-800">
          {diff}
        </pre>
      ) : (
        <div className="overflow-x-auto rounded border border-zinc-200 dark:border-zinc-800">
          <table className="w-full table-fixed border-collapse text-left font-mono text-xs">
            <caption className="sr-only">Side-by-side diff, before and after</caption>
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800">
                <th scope="col" className="w-1/2 px-2 py-1 font-medium">
                  Before
                </th>
                <th scope="col" className="w-1/2 border-l border-zinc-200 px-2 py-1 font-medium dark:border-zinc-800">
                  After
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row, index) => (
                <tr key={index} className="border-b border-zinc-100 last:border-b-0 dark:border-zinc-900">
                  <td className={`whitespace-pre-wrap break-words px-2 py-0.5 ${cellClass(row.oldChanged ? "removed" : "unchanged")}`}>
                    {row.oldChanged ? "- " : "  "}{row.oldLine ?? ""}
                  </td>
                  <td className={`whitespace-pre-wrap break-words border-l border-zinc-200 px-2 py-0.5 dark:border-zinc-800 ${cellClass(row.newChanged ? "added" : "unchanged")}`}>
                    {row.newChanged ? "+ " : "  "}{row.newLine ?? ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
