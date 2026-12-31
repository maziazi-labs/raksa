// The input panel: pick a sample app or paste a FastAPI file, then start.
//
// Titles, tags, summaries, counts and code all come from GET /api/v1/fixtures.
// Nothing about a sample is written here; the panel only chooses words for the
// tag enum. A selected fixture is sent by id, and any edit turns it into a
// custom bundle. The request size is measured against the same 32 KiB limit
// the API applies (api/limits.py: MAX_REQUEST_BODY_BYTES).
//
// Pasted text stays in a plain <textarea>; it is parsed as code by the API,
// never as HTML by this page.

import { useEffect, useState } from "react";

import { NETWORK_ERROR_MESSAGE, startScan } from "../api/client";
import type { FixtureSummary, ScanRequest, ScanResponse, StageTrace } from "../api/schema";

export type { FixtureSummary };

export const FIXTURES_URL = "/api/v1/fixtures";
export const ENTRY_FILE = "app.py";
/** api/limits.py: MAX_REQUEST_BODY_BYTES */
export const MAX_REQUEST_BYTES = 32 * 1024;

export type VulnClass = NonNullable<FixtureSummary["vuln_class"]>;
type StageStatus = StageTrace["status"];

export interface TargetPanelProps {
  /** True while a scan is queued or running: the primary button stays disabled. */
  scanning?: boolean;
  /** Latest stage traces, for the panel's progress bars. */
  stages?: StageTrace[];
  /** Called with the accepted scan and the chosen sample title (or null). */
  onScanStarted?: (scan: ScanResponse, target: string | null) => void;
  /** Called with a start failure (or null when the target is edited), when the page owns notices. */
  onStartError?: (error: unknown) => void;
}

const VULN_CLASS_LABELS: Record<VulnClass, string> = {
  idor: "IDOR",
  sqli: "SQL injection",
  cmdi: "Command injection",
  path_traversal: "Path traversal",
};

/** The three sample apps on the start panel, in the order of the design. */
const FEATURED_IDS = ["idor-invoice", "sqli-search", "benign-admin-route"] as const;
const SAMPLE_COUNT = 3;

const PROGRESS_STAGES: ReadonlyArray<readonly [string, StageTrace["stage"]]> = [
  ["Recon", "recon"],
  ["Attack", "attack"],
  ["Fix", "remediation"],
  ["Verify", "verification"],
  ["Audit", "ledger"],
];

const encoder = new TextEncoder();

export function byteLength(text: string): number {
  return encoder.encode(text).length;
}

export function formatBytes(bytes: number): string {
  return bytes.toLocaleString("en-US");
}

function bytesText(bytes: number): string {
  return bytes === 1 ? "1 byte" : `${formatBytes(bytes)} bytes`;
}

export function tagLabel(vulnClass: FixtureSummary["vuln_class"]): string {
  return vulnClass === null ? "Benign" : VULN_CLASS_LABELS[vulnClass];
}

/** At most three samples: the featured ids when present, then the API order. */
export function pickSamples(fixtures: FixtureSummary[]): FixtureSummary[] {
  const byId = new Map(fixtures.map((fixture) => [fixture.id, fixture]));
  const picked: FixtureSummary[] = [];
  for (const id of FEATURED_IDS) {
    const fixture = byId.get(id);
    if (fixture !== undefined && !picked.includes(fixture)) picked.push(fixture);
  }
  for (const fixture of fixtures) {
    if (picked.length >= SAMPLE_COUNT) break;
    if (!picked.includes(fixture)) picked.push(fixture);
  }
  return picked.slice(0, SAMPLE_COUNT);
}

export function listCounts(fixtures: FixtureSummary[]): {
  safe: number;
  vulnerable: number;
} {
  let safe = 0;
  for (const fixture of fixtures) {
    if (fixture.vuln_class === null) safe += 1;
  }
  return { safe, vulnerable: fixtures.length - safe };
}

/** The exact request body the dashboard will POST for this choice. */
export function buildScanRequest(source: string, fixtureId: string | null): ScanRequest {
  if (fixtureId !== null) return { fixture_id: fixtureId };
  return { bundle: { files: { [ENTRY_FILE]: source }, entry_file: ENTRY_FILE } };
}

/** Bytes of the JSON body, plus nothing else: what counts against the 32 KiB limit. */
export function bundleCost(request: ScanRequest): number {
  return byteLength(JSON.stringify(request));
}

function isVulnClass(value: unknown): value is VulnClass {
  return typeof value === "string" && Object.hasOwn(VULN_CLASS_LABELS, value);
}

function isFixtureSummary(value: unknown): value is FixtureSummary {
  if (value === null || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  return (
    typeof item.id === "string" &&
    typeof item.title === "string" &&
    typeof item.summary === "string" &&
    typeof item.source === "string" &&
    (item.vuln_class === null || isVulnClass(item.vuln_class))
  );
}

async function getFixtures(signal: AbortSignal): Promise<FixtureSummary[]> {
  const response = await fetch(FIXTURES_URL, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });
  if (!response.ok) {
    throw new Error(`The fixture list could not be loaded (HTTP ${response.status}).`);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Error("The fixture list from the Raksa API could not be read.");
  }
  if (!Array.isArray(body) || !body.every(isFixtureSummary)) {
    throw new Error("The fixture list from the Raksa API was not in the expected shape.");
  }
  return body;
}

/** The small cloth tag mark: torn for a vulnerable class, whole for benign. */
function TagMark({ vulnerable }: { vulnerable: boolean }) {
  return (
    <svg
      viewBox="0 0 18 18"
      width="18"
      height="18"
      aria-hidden="true"
      focusable="false"
      className="block shrink-0"
    >
      {vulnerable ? (
        <>
          <path d="M6 0h6v6H6zM0 6h6v6H0zM6 12h6v6H6z" className="fill-leak" />
          <path d="M0 0h6v6H0zM0 12h6v6H0z" className="fill-ink" />
          <path d="M14 2h2v2h-2zM14 14h2v2h-2z" className="fill-leak" />
        </>
      ) : (
        <>
          <path
            d="M0 0h6v6H0zM0 12h6v6H0zM6 6h6v6H6zM12 0h6v6h-6zM12 12h6v6h-6z"
            className="fill-ink"
          />
          <path d="M0 6h6v6H0zM6 0h6v6H6zM6 12h6v6H6zM12 6h6v6h-6z" className="fill-intact" />
        </>
      )}
    </svg>
  );
}

function Tag({ vulnClass }: { vulnClass: FixtureSummary["vuln_class"] }) {
  return (
    <span className="flex shrink-0 items-center gap-2 text-sm leading-5 text-ink">
      <TagMark vulnerable={vulnClass !== null} />
      <span>{tagLabel(vulnClass)}</span>
    </span>
  );
}

function StageProgress({ stages }: { stages: StageTrace[] | undefined }) {
  const statuses = new Map<StageTrace["stage"], StageStatus>();
  for (const trace of stages ?? []) statuses.set(trace.stage, trace.status);
  return (
    <ol aria-hidden="true" className="flex w-full gap-2">
      {PROGRESS_STAGES.map(([label, stage]) => {
        const status = statuses.get(stage);
        const bar =
          status === undefined
            ? "bg-line-strong"
            : status === "COMPLETED"
              ? "bg-ink"
              : status === "RUNNING"
                ? "bg-notice"
                : "bg-line";
        const text =
          status === undefined || status === "COMPLETED" || status === "RUNNING"
            ? "text-ink"
            : "text-ink-2";
        return (
          <li key={stage} className="flex min-w-0 flex-1 flex-col gap-2">
            <span className={`block h-1 rounded-sm ${bar}`} />
            <span className={`text-[13px] font-medium leading-[18px] ${text}`}>{label}</span>
          </li>
        );
      })}
    </ol>
  );
}

export function TargetPanel({
  scanning = false,
  stages,
  onScanStarted,
  onStartError,
}: TargetPanelProps) {
  const [fixtures, setFixtures] = useState<FixtureSummary[]>([]);
  const [loadingFixtures, setLoadingFixtures] = useState(true);
  const [fixturesError, setFixturesError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [source, setSource] = useState("");
  const [showAll, setShowAll] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [startedScan, setStartedScan] = useState<ScanResponse | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoadingFixtures(true);
    setFixturesError(null);
    getFixtures(controller.signal)
      .then((items) => {
        if (controller.signal.aborted) return;
        setFixtures(items);
      })
      .catch((caught: unknown) => {
        if (controller.signal.aborted) return;
        const message =
          caught instanceof TypeError
            ? NETWORK_ERROR_MESSAGE
            : caught instanceof Error
              ? caught.message
              : String(caught);
        setFixturesError(message);
      })
      .finally(() => {
        if (controller.signal.aborted) return;
        setLoadingFixtures(false);
      });
    return () => controller.abort();
  }, []);

  const custom = selectedId === null;
  const bundleBytes = bundleCost(buildScanRequest(source, null));
  const overLimit = custom && bundleBytes > MAX_REQUEST_BYTES;
  const hasTarget = selectedId !== null || source.trim() !== "";
  const canSubmit = hasTarget && !overLimit;
  const busy = scanning || submitting;
  const samples = pickSamples(fixtures);
  const counts = listCounts(fixtures);
  const selectedFixture = fixtures.find((fixture) => fixture.id === selectedId) ?? null;

  const resetOutcome = () => {
    setSubmitError(null);
    setStartedScan(null);
    onStartError?.(null);
  };

  const selectFixture = (fixture: FixtureSummary) => {
    setSelectedId(fixture.id);
    setSource(fixture.source);
    setShowAll(false);
    resetOutcome();
  };

  const changeSource = (value: string) => {
    setSource(value);
    // Any edit turns the target into custom code, sent as a bundle.
    setSelectedId(null);
    resetOutcome();
  };

  const submit = async () => {
    if (!canSubmit || busy) return;
    setSubmitting(true);
    resetOutcome();
    try {
      const scan = await startScan(buildScanRequest(source, selectedId));
      setStartedScan(scan);
      onScanStarted?.(scan, selectedFixture?.title ?? null);
    } catch (caught) {
      if (onStartError !== undefined) {
        onStartError(caught);
      } else {
        setSubmitError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const renderFixtureButton = (fixture: FixtureSummary, inList: boolean) => {
    const selected = selectedId === fixture.id;
    const title = fixture.title.trim() !== "" ? fixture.title : fixture.id;
    return (
      <button
        type="button"
        key={fixture.id}
        aria-pressed={selected}
        onClick={() => selectFixture(fixture)}
        className={`flex w-full items-center justify-between gap-4 rounded-sm bg-surface px-4 py-3 text-left ${
          selected ? "border-2 border-ink" : "border border-line-strong hover:border-ink"
        }`}
      >
        {inList && (
          <span className="mt-0.5 self-start">
            <TagMark vulnerable={fixture.vuln_class !== null} />
          </span>
        )}
        <span className="min-w-0 flex-1">
          <span
            className={`block text-[15px] leading-[22px] text-ink ${
              selected || inList ? "font-semibold" : "font-medium"
            }`}
          >
            {title}
          </span>
          {fixture.summary.trim() !== "" && (
            <span
              className={`mt-0.5 block text-sm text-ink-2 ${
                inList ? "leading-[22px]" : "leading-5"
              }`}
            >
              {fixture.summary}
            </span>
          )}
          {inList && (
            <span className="mt-1 flex flex-wrap items-center gap-x-2 font-mono text-[13px] leading-5 text-ink-2">
              <span>{fixture.id}</span>
              <span>{tagLabel(fixture.vuln_class)}</span>
            </span>
          )}
        </span>
        {inList ? (
          <span className="shrink-0 self-center text-sm font-semibold leading-[22px] text-ink underline underline-offset-2">
            Run
          </span>
        ) : (
          <Tag vulnClass={fixture.vuln_class} />
        )}
      </button>
    );
  };

  return (
    <section
      id="target-panel"
      aria-label="Target"
      tabIndex={-1}
      className="rounded-sm bg-sunken p-5 sm:p-7 lg:p-8"
    >
      {showAll ? (
        <div className="flex flex-col gap-4">
          <h2 className="text-lg font-semibold leading-[26px] text-ink">
            All {fixtures.length} sample app{fixtures.length === 1 ? "" : "s"}
          </h2>
          {(
            [
              ["Vulnerable", fixtures.filter((fixture) => fixture.vuln_class !== null)],
              ["Safe", fixtures.filter((fixture) => fixture.vuln_class === null)],
            ] as const
          ).map(([group, items]) =>
            items.length === 0 ? null : (
              <section
                key={group}
                aria-label={group}
                className="flex flex-col gap-2"
              >
                <h3 className="text-base font-semibold leading-6 text-ink">{group}</h3>
                <ul className="flex flex-col gap-2">
                  {items.map((fixture) => (
                    <li key={fixture.id}>{renderFixtureButton(fixture, true)}</li>
                  ))}
                </ul>
              </section>
            ),
          )}
          <button
            type="button"
            onClick={() => setShowAll(false)}
            className="inline-flex min-h-11 items-center self-start rounded-sm border border-ink bg-surface px-4 py-3 text-sm font-semibold leading-5 text-ink hover:bg-raised"
          >
            Back to the playground
          </button>
        </div>
      ) : (
        <div className="flex flex-col gap-6">
          <div className="flex flex-col gap-2">
            <h2 className="text-base font-semibold leading-6 text-ink">Pick a sample app</h2>
            {loadingFixtures && (
              <p role="status" className="text-sm leading-5 text-ink-2">
                Loading sample apps…
              </p>
            )}
            {fixturesError !== null && (
              <p role="alert" className="text-sm leading-5 text-ink">
                {fixturesError}
              </p>
            )}
            {!loadingFixtures && fixturesError === null && fixtures.length === 0 && (
              <p className="text-sm leading-5 text-ink-2">
                No sample apps are available. Paste a FastAPI file instead.
              </p>
            )}
            {!loadingFixtures && fixturesError === null && fixtures.length > 0 && (
              <>
                <ul aria-label="Sample apps" className="flex flex-col gap-2">
                  {samples.map((fixture) => (
                    <li key={fixture.id}>{renderFixtureButton(fixture, false)}</li>
                  ))}
                </ul>
                <button
                  type="button"
                  onClick={() => setShowAll(true)}
                  className="inline-flex min-h-11 items-center self-start text-sm font-medium leading-6 text-ink underline underline-offset-2 hover:text-ink-2"
                >
                  Browse all {fixtures.length} ({counts.safe} safe, {counts.vulnerable}{" "}
                  vulnerable)
                </button>
              </>
            )}
          </div>

          <div className="flex flex-col gap-2">
            <label
              htmlFor="target-source"
              className="text-base font-semibold leading-6 text-ink"
            >
              Or paste a FastAPI file (max 32 KiB)
            </label>
            <textarea
              id="target-source"
              value={source}
              onChange={(event) => changeSource(event.target.value)}
              spellCheck={false}
              rows={12}
              placeholder="Paste your FastAPI file here"
              aria-describedby={custom && source !== "" ? "target-bundle-cost" : undefined}
              className="w-full resize-y rounded-sm border border-line-strong bg-surface p-4 font-mono text-[13px] leading-[22px] text-ink placeholder:text-ink-2"
            />
            {custom && source !== "" && (
              <p
                id="target-bundle-cost"
                role={overLimit ? "alert" : undefined}
                className={`text-sm leading-5 ${overLimit ? "text-ink" : "text-ink-2"}`}
              >
                {overLimit
                  ? `Too large: ${formatBytes(bundleBytes)} bytes is ${bytesText(
                      bundleBytes - MAX_REQUEST_BYTES,
                    )} over the 32 KiB limit.`
                  : `Your file fits: ${formatBytes(bundleBytes)} of ${formatBytes(
                      MAX_REQUEST_BYTES,
                    )} bytes.`}
              </p>
            )}
            <p className="text-sm leading-5 text-ink-2">
              Pasted code goes to an external LLM provider and a Daytona cloud sandbox. Do not
              paste secrets. For private code, use the CLI.
            </p>
          </div>

          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => void submit()}
                disabled={busy || !canSubmit}
                aria-busy={submitting}
                className="inline-flex min-h-11 items-center justify-center rounded-sm border border-ink bg-ink px-4 py-3 text-sm font-semibold leading-5 text-surface hover:bg-ink-2 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Run security gate
              </button>
              {busy && (
                <p role="status" className="text-sm leading-5 text-ink-2">
                  {scanning ? "Running now." : "Starting the scan…"}
                </p>
              )}
            </div>
            {submitError !== null && (
              <p
                role="alert"
                className="rounded-sm border border-notice-field bg-notice-field px-3 py-2 text-sm leading-5 text-ink"
              >
                {submitError}
              </p>
            )}
            {startedScan !== null && (
              <p role="status" className="sr-only">
                Scan {startedScan.scan_id} started.
              </p>
            )}
          </div>

          <StageProgress stages={stages} />
        </div>
      )}
    </section>
  );
}
