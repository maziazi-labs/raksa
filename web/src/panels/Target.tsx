// The Target panel: pick a built-in fixture or paste a FastAPI file, then start.
//
// A plain <textarea> is the editor on purpose. A code editor library would add
// its own JavaScript to the dashboard bundle; the textarea adds 0 bytes. The
// byte counter below watches the real scan request body against the same 32 KB
// limit the API applies (api/limits.py: MAX_REQUEST_BODY_BYTES).
//
// ScanRequest and ScanResponse come from web/src/api/schema.ts, which is
// generated from the server's OpenAPI schema. FixtureSummary mirrors
// api/fixtures.py:FixtureSummary; the fixtures endpoint is not in the generated
// schema yet because api/main.py does not mount its router.

import { useEffect, useState } from "react";

import { NETWORK_ERROR_MESSAGE, startScan } from "../api/client";
import type { ScanRequest, ScanResponse, SinkInfo } from "../api/schema";

export const FIXTURES_URL = "/api/v1/fixtures";
export const ENTRY_FILE = "app.py";
/** api/limits.py: MAX_REQUEST_BODY_BYTES */
export const MAX_REQUEST_BYTES = 32 * 1024;

export type VulnClass = SinkInfo["vuln_class"];

export interface FixtureSummary {
  id: string;
  title: string;
  summary: string;
  vuln_class: VulnClass | null;
  source: string;
}

export interface TargetPanelProps {
  /** True while a scan is queued or running: `Run security gate` stays disabled. */
  scanning?: boolean;
  /** Called with the queued scan so the dashboard can start polling it. */
  onScanStarted?: (scan: ScanResponse) => void;
}

const VULN_CLASS_LABELS: Record<VulnClass, string> = {
  idor: "IDOR",
  sqli: "SQL injection",
  cmdi: "Command injection",
  path_traversal: "Path traversal",
};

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

/** The exact request body the dashboard will POST for this choice. */
export function buildScanRequest(source: string, fixtureId: string | null): ScanRequest {
  if (fixtureId !== null) return { fixture_id: fixtureId };
  return { bundle: { files: { [ENTRY_FILE]: source }, entry_file: ENTRY_FILE } };
}

/** Bytes of the JSON body, plus nothing else: what counts against the 32 KB limit. */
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

export function TargetPanel({ scanning = false, onScanStarted }: TargetPanelProps) {
  const [fixtures, setFixtures] = useState<FixtureSummary[]>([]);
  const [loadingFixtures, setLoadingFixtures] = useState(true);
  const [fixturesError, setFixturesError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [source, setSource] = useState("");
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

  const sourceBytes = byteLength(source);
  const bundleBytes = bundleCost(buildScanRequest(source, null));
  const overLimit = bundleBytes > MAX_REQUEST_BYTES;
  const hasTarget = selectedId !== null || source.trim() !== "";
  const canSubmit = hasTarget && !overLimit;
  const busy = scanning || submitting;

  const resetOutcome = () => {
    setSubmitError(null);
    setStartedScan(null);
  };

  const selectFixture = (fixture: FixtureSummary) => {
    setSelectedId(fixture.id);
    setSource(fixture.source);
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
      onScanStarted?.(scan);
    } catch (caught) {
      setSubmitError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section
      aria-label="Target"
      className="rounded-lg border border-zinc-200 p-4 dark:border-zinc-800"
    >
      <h2 id="target-heading" tabIndex={-1} className="font-medium">
        Target
      </h2>
      <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
        Pick a fixture or paste a FastAPI file, then press Run security gate.
      </p>

      <fieldset className="mt-4">
        <legend className="text-sm font-medium">Built-in fixtures</legend>
        <p className="mt-1 text-xs text-zinc-600 dark:text-zinc-400">
          A vulnerability tag marks a fixture that is vulnerable on purpose. Benign fixtures
          are meant to pass.
        </p>
        {loadingFixtures && (
          <p role="status" className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
            Loading fixtures…
          </p>
        )}
        {fixturesError !== null && (
          <p role="alert" className="mt-1 text-sm text-red-700 dark:text-red-400">
            {fixturesError}
          </p>
        )}
        {!loadingFixtures && fixturesError === null && fixtures.length === 0 && (
          <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
            No built-in fixtures are available. Paste a FastAPI file instead.
          </p>
        )}
        <ul className="mt-2 space-y-2">
          {fixtures.map((fixture) => {
            const selected = selectedId === fixture.id;
            return (
              <li key={fixture.id}>
                <button
                  type="button"
                  aria-pressed={selected}
                  onClick={() => selectFixture(fixture)}
                  className={`w-full rounded border p-3 text-left ${
                    selected
                      ? "border-zinc-900 bg-zinc-50 dark:border-zinc-100 dark:bg-zinc-900"
                      : "border-zinc-500 dark:border-zinc-400"
                  }`}
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="font-medium">{fixture.title}</span>
                    <span className="rounded bg-zinc-100 px-2 py-0.5 text-xs text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                      {fixture.vuln_class === null
                        ? "Benign"
                        : VULN_CLASS_LABELS[fixture.vuln_class]}
                    </span>
                  </span>
                  <span className="mt-1 block text-sm text-zinc-600 dark:text-zinc-400">
                    {fixture.summary}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </fieldset>

      <div className="mt-4">
        <label htmlFor="target-source" className="block text-sm font-medium">
          FastAPI file ({ENTRY_FILE})
        </label>
        <textarea
          id="target-source"
          value={source}
          onChange={(event) => changeSource(event.target.value)}
          spellCheck={false}
          rows={16}
          placeholder="from fastapi import FastAPI"
          aria-describedby="target-bundle-cost"
          className="mt-1 w-full rounded border border-zinc-300 bg-white p-2 font-mono text-sm text-zinc-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
        />
        <p
          id="target-bundle-cost"
          className="mt-1 text-sm text-zinc-600 dark:text-zinc-400"
        >
          Source: {bytesText(sourceBytes)} · Bundle cost: {formatBytes(bundleBytes)} /{" "}
          {formatBytes(MAX_REQUEST_BYTES)} bytes
        </p>
        {selectedId !== null && (
          <p className="mt-1 text-xs text-zinc-600 dark:text-zinc-400">
            The selected fixture is sent by id. Editing the source switches to a custom scan.
          </p>
        )}
        {overLimit && (
          <p role="alert" className="mt-1 text-sm text-red-700 dark:text-red-400">
            Too large: {formatBytes(bundleBytes)} bytes is{" "}
            {bytesText(bundleBytes - MAX_REQUEST_BYTES)} over the 32 KB limit.
          </p>
        )}
      </div>

      <p className="mt-4 text-sm text-zinc-600 dark:text-zinc-400">
        Pasted code goes to an LLM provider and a cloud sandbox.
      </p>

      <div className="mt-4 flex items-center gap-3">
        <button
          type="button"
          onClick={() => void submit()}
          disabled={busy || !canSubmit}
          aria-busy={submitting}
          className="rounded bg-zinc-900 px-4 py-2 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-50 dark:bg-zinc-100 dark:text-zinc-900"
        >
          Run security gate
        </button>
        {busy && (
          <span role="status" className="text-sm text-zinc-600 dark:text-zinc-400">
            {scanning ? "A scan is running." : "Starting the scan…"}
          </span>
        )}
      </div>

      {startedScan !== null && (
        <p role="status" className="mt-2 text-sm text-zinc-700 dark:text-zinc-300">
          Scan {startedScan.scan_id} started.
        </p>
      )}
      {submitError !== null && (
        <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-400">
          {submitError}
        </p>
      )}
    </section>
  );
}
