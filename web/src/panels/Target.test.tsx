import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import patchedRaw from "../test/responses/patched.json?raw";
import type { FixtureSummary, ScanRequest, ScanResponse } from "../api/schema";
import {
  FIXTURES_URL,
  MAX_REQUEST_BYTES,
  TargetPanel,
  buildScanRequest,
  bundleCost,
  byteLength,
  formatBytes,
  pickSamples,
} from "./Target";
import type { TargetPanelProps } from "./Target";
import { Playground } from "../pages/Playground";

const RECORDED = (JSON.parse(patchedRaw) as { response: ScanResponse }).response;

/** Recorded answer with only the queue state changed, for a POST in flight. */
function queued(scanId = "scan-1"): ScanResponse {
  return { ...RECORDED, scan_id: scanId, status: "QUEUED", stages: [] };
}

const SCAN = queued();

const FIXTURES: FixtureSummary[] = [
  {
    id: "benign-admin-route",
    title: "Admin route that may read every tenant",
    summary:
      "An unfiltered admin listing is gated by an admin token, and tenant secrets require the matching tenant token.",
    vuln_class: null,
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n',
  },
  {
    id: "benign-echo",
    title: "Echo endpoint that refuses canary-shaped reflection",
    summary:
      "Input is echoed verbatim as data, but canary-shaped values and harness names are refused.",
    vuln_class: null,
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n',
  },
  {
    id: "cmdi-ping",
    title: "Command injection in the ping tool",
    summary: "The host parameter is interpolated into a shell command run with shell=True.",
    vuln_class: "cmdi",
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n',
  },
  {
    id: "idor-invoice",
    title: "Invoice IDOR",
    summary: "Tenant A reads tenant B's invoice, including the canary in tenant B's note.",
    vuln_class: "idor",
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n@app.get("/invoices/{id}")\ndef read(id: int):\n    return {}\n',
  },
  {
    id: "sqli-search",
    title: "SQL injection in product search",
    summary: "An f-string in a LIKE clause lets a UNION payload read the planted sqlite secret.",
    vuln_class: "sqli",
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n@app.get("/search")\ndef search(q: str):\n    return []\n',
  },
];

interface RecordedRequest {
  url: string;
  init: RequestInit;
}

interface FakeServerOptions {
  fixtures?: FixtureSummary[];
  fixturesStatus?: number;
  scan?: (body: ScanRequest) => Response;
}

function jsonResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function fakeServer(options: FakeServerOptions = {}) {
  const requests: RecordedRequest[] = [];
  const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request: RecordedRequest = { url: String(input), init: init ?? {} };
    requests.push(request);
    if (request.url === FIXTURES_URL) {
      const status = options.fixturesStatus ?? 200;
      if (status !== 200) {
        return jsonResponse({ detail: "fixtures are unavailable" }, status);
      }
      return jsonResponse(options.fixtures ?? FIXTURES);
    }
    if (request.url === "/api/v1/scans" && request.init.method === "POST") {
      const body = JSON.parse(String(request.init.body)) as ScanRequest;
      return options.scan ? options.scan(body) : jsonResponse(SCAN, 202);
    }
    return jsonResponse({ detail: "not found" }, 404);
  });
  vi.stubGlobal("fetch", fetch);
  return { requests, fetch };
}

async function renderPanel(props: TargetPanelProps = {}) {
  const view = render(<TargetPanel {...props} />);
  await screen.findByRole("list", { name: "Sample apps" });
  return view;
}

function editor(): HTMLTextAreaElement {
  return screen.getByLabelText("Or paste a FastAPI file (max 32 KiB)") as HTMLTextAreaElement;
}

function runButton(): HTMLButtonElement {
  return screen.getByRole("button", { name: "Run security gate" }) as HTMLButtonElement;
}

function sampleList(): HTMLElement {
  return screen.getByRole("list", { name: "Sample apps" });
}

function browseButton(): HTMLButtonElement {
  return screen.getByRole("button", { name: /^Browse all / }) as HTMLButtonElement;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  delete (window as unknown as { __xss?: unknown }).__xss;
});

test("lists three sample apps from the API, then Browse all with counts from the list", async () => {
  const server = fakeServer();
  const { container } = await renderPanel();

  expect(server.requests.map((request) => request.url)).toEqual([FIXTURES_URL]);
  const samples = within(sampleList()).getAllByRole("button");
  expect(samples).toHaveLength(3);
  expect(samples.map((button) => button.getAttribute("aria-pressed"))).toEqual([
    "false",
    "false",
    "false",
  ]);
  expect(samples[0]?.textContent).toContain(FIXTURES[3]?.title);
  expect(samples[0]?.textContent).toContain(FIXTURES[3]?.summary);
  expect(samples[0]?.textContent).toContain("IDOR");
  expect(samples[1]?.textContent).toContain(FIXTURES[4]?.title);
  expect(samples[1]?.textContent).toContain("SQL injection");
  expect(samples[2]?.textContent).toContain(FIXTURES[0]?.title);
  expect(samples[2]?.textContent).toContain("Benign");

  // 5 fixtures, 2 safe and 3 vulnerable; a number other than the prototype's 14.
  expect(browseButton().textContent).toBe("Browse all 5 (2 safe, 3 vulnerable)");
  expect(screen.queryByRole("button", { name: /Open the live demo/ })).toBeNull();
  expect(container.textContent).toContain("Do not paste secrets.");
  expect(editor().value).toBe("");
});

test("pickSamples falls back to the API order when a featured sample is missing", () => {
  const samples = pickSamples(FIXTURES.filter((fixture) => fixture.id !== "sqli-search"));
  expect(samples.map((fixture) => fixture.id)).toEqual([
    "idor-invoice",
    "benign-admin-route",
    "benign-echo",
  ]);
});

test("Browse all shows the full list grouped by census and selects a fixture", async () => {
  fakeServer();
  await renderPanel();

  fireEvent.click(browseButton());
  expect(screen.getByRole("heading", { name: "All 5 sample apps" })).toBeTruthy();
  const vulnerable = screen.getByRole("region", { name: "Vulnerable" });
  const safe = screen.getByRole("region", { name: "Safe" });
  expect(within(vulnerable).getAllByRole("button")).toHaveLength(3);
  expect(within(safe).getAllByRole("button")).toHaveLength(2);
  expect(
    within(vulnerable).getByRole("button", { name: /Command injection in the ping tool/ }),
  ).toBeTruthy();

  fireEvent.click(within(vulnerable).getByRole("button", { name: /SQL injection in product search/ }));
  expect(screen.getByRole("list", { name: "Sample apps" })).toBeTruthy();
  expect(editor().value).toBe(FIXTURES[4]?.source);
  expect(
    screen.getByRole("button", { name: /SQL injection in product search/ }).getAttribute(
      "aria-pressed",
    ),
  ).toBe("true");

  fireEvent.click(browseButton());
  fireEvent.click(screen.getByRole("button", { name: "Back to the playground" }));
  expect(screen.getByRole("list", { name: "Sample apps" })).toBeTruthy();
});

test("selecting a sample shows its source and submits its fixture_id only", async () => {
  const server = fakeServer();
  const onScanStarted = vi.fn();
  await renderPanel({ onScanStarted });

  const idor = screen.getByRole("button", { name: /Invoice IDOR/ });
  fireEvent.click(idor);

  expect(editor().value).toBe(FIXTURES[3]?.source);
  expect(idor.getAttribute("aria-pressed")).toBe("true");
  expect(runButton().disabled).toBe(false);

  fireEvent.click(runButton());

  await waitFor(() => expect(onScanStarted).toHaveBeenCalledWith(SCAN, "Invoice IDOR"));
  const post = server.requests.find((request) => request.url === "/api/v1/scans");
  expect(post?.init.method).toBe("POST");
  expect(JSON.parse(String(post?.init.body))).toEqual({ fixture_id: "idor-invoice" });
  expect(screen.getByText("Scan scan-1 started.")).toBeTruthy();
});

test("pasted code is rendered as text, never as HTML, and posts the FastAPI bundle", async () => {
  const server = fakeServer();
  const onScanStarted = vi.fn();
  const { container } = await renderPanel({ onScanStarted });
  const source =
    'from fastapi import FastAPI\nAPP = FastAPI()\nNOTE = """<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>"""\n';

  fireEvent.change(editor(), { target: { value: source } });

  expect(editor().value).toBe(source);
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("script")).toBeNull();
  expect((window as unknown as { __xss?: unknown }).__xss).toBeUndefined();
  expect(screen.getByText(/Your file fits:/)).toBeTruthy();

  fireEvent.click(runButton());

  await waitFor(() => expect(onScanStarted).toHaveBeenCalledWith(SCAN, null));
  const post = server.requests.find((request) => request.url === "/api/v1/scans");
  expect(JSON.parse(String(post?.init.body))).toEqual({
    bundle: { files: { "app.py": source }, entry_file: "app.py" },
  });
});

test("editing a selected fixture switches to a custom bundle", async () => {
  const server = fakeServer();
  const onScanStarted = vi.fn();
  await renderPanel({ onScanStarted });
  fireEvent.click(screen.getByRole("button", { name: /Invoice IDOR/ }));
  const source = 'from fastapi import FastAPI\napp = FastAPI()\n';

  fireEvent.change(editor(), { target: { value: source } });

  expect(
    screen.getByRole("button", { name: /Invoice IDOR/ }).getAttribute("aria-pressed"),
  ).toBe("false");
  fireEvent.click(runButton());

  await waitFor(() => expect(onScanStarted).toHaveBeenCalledWith(SCAN, null));
  const post = server.requests.find((request) => request.url === "/api/v1/scans");
  expect(JSON.parse(String(post?.init.body))).toEqual({
    bundle: { files: { "app.py": source }, entry_file: "app.py" },
  });
});

test("a file over 32 KiB shows the measured overage and disables the run button", async () => {
  const server = fakeServer();
  const onScanStarted = vi.fn();
  await renderPanel({ onScanStarted });
  const tooLarge = "a".repeat(MAX_REQUEST_BYTES);
  const expectedBytes = bundleCost(buildScanRequest(tooLarge, null));
  const overage = expectedBytes - MAX_REQUEST_BYTES;

  fireEvent.change(editor(), { target: { value: tooLarge } });

  expect(expectedBytes).toBeGreaterThan(MAX_REQUEST_BYTES);
  const alert = screen.getByRole("alert");
  expect(alert.textContent).toBe(
    `Too large: ${formatBytes(expectedBytes)} bytes is ${overage} bytes over the 32 KiB limit.`,
  );
  expect(runButton().disabled).toBe(true);

  fireEvent.click(runButton());
  expect(server.requests.filter((request) => request.url === "/api/v1/scans")).toHaveLength(0);
  expect(onScanStarted).not.toHaveBeenCalled();
});

test("exactly 32 KiB is allowed and one byte more is not", async () => {
  fakeServer();
  await renderPanel();
  const overhead = bundleCost(buildScanRequest("", null));
  const exact = "a".repeat(MAX_REQUEST_BYTES - overhead);
  expect(bundleCost(buildScanRequest(exact, null))).toBe(MAX_REQUEST_BYTES);

  fireEvent.change(editor(), { target: { value: exact } });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(runButton().disabled).toBe(false);
  expect(
    screen.getByText(
      `Your file fits: ${formatBytes(MAX_REQUEST_BYTES)} of ${formatBytes(MAX_REQUEST_BYTES)} bytes.`,
    ),
  ).toBeTruthy();

  fireEvent.change(editor(), { target: { value: exact + "a" } });
  expect(screen.getByRole("alert").textContent).toContain(
    `Too large: ${formatBytes(MAX_REQUEST_BYTES + 1)} bytes is 1 byte over the 32 KiB limit.`,
  );
  expect(runButton().disabled).toBe(true);
});

test("the size line counts UTF-8 bytes against the 32 KiB limit", async () => {
  fakeServer();
  await renderPanel();
  const source = "é";
  const expectedBytes = bundleCost(buildScanRequest(source, null));

  fireEvent.change(editor(), { target: { value: source } });

  expect(source.length).toBe(1);
  expect(byteLength(source)).toBe(2);
  expect(
    screen.getByText(
      `Your file fits: ${formatBytes(expectedBytes)} of ${formatBytes(MAX_REQUEST_BYTES)} bytes.`,
    ),
  ).toBeTruthy();
});

test("an empty target cannot be submitted", async () => {
  fakeServer();
  await renderPanel();

  expect(runButton().disabled).toBe(true);
  fireEvent.change(editor(), { target: { value: "   \n  " } });
  expect(runButton().disabled).toBe(true);
  fireEvent.click(runButton());
  expect(screen.queryByRole("alert")).toBeNull();
});

test("no sample apps leaves the paste field usable", async () => {
  const server = fakeServer({ fixtures: [] });
  const onScanStarted = vi.fn();
  render(<TargetPanel onScanStarted={onScanStarted} />);

  expect(await screen.findByText(/No sample apps are available/)).toBeTruthy();
  expect(screen.queryByRole("list", { name: "Sample apps" })).toBeNull();
  expect(screen.queryByRole("button", { name: /^Browse all / })).toBeNull();

  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });
  fireEvent.click(runButton());
  await waitFor(() => expect(onScanStarted).toHaveBeenCalledWith(SCAN, null));
  const post = server.requests.find((request) => request.url === "/api/v1/scans");
  expect(JSON.parse(String(post?.init.body))).toEqual({
    bundle: { files: { "app.py": "app = FastAPI()" }, entry_file: "app.py" },
  });
});

test("a failed fixture request is reported and the paste field still works", async () => {
  fakeServer({ fixturesStatus: 503 });
  const onScanStarted = vi.fn();
  render(<TargetPanel onScanStarted={onScanStarted} />);

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("The fixture list could not be loaded (HTTP 503).");
  expect(screen.queryByRole("list", { name: "Sample apps" })).toBeNull();
  expect(screen.queryByRole("button", { name: /^Browse all / })).toBeNull();
  expect(editor().value).toBe("");

  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });
  fireEvent.click(runButton());
  await waitFor(() => expect(onScanStarted).toHaveBeenCalledTimes(1));
});

test("shows an error when the fixture list is not JSON", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response("<!doctype html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        }),
    ),
  );

  render(<TargetPanel />);

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("The fixture list from the Raksa API could not be read.");
});

test("shows an error when the fixture list is not in the expected shape", async () => {
  fakeServer({ fixtures: [{ id: "broken" } as unknown as FixtureSummary] });

  render(<TargetPanel />);

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("The fixture list from the Raksa API was not in the expected shape.");
});

test("Run security gate stays disabled while a scan runs", async () => {
  fakeServer();
  const { rerender } = await renderPanel();
  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });
  expect(runButton().disabled).toBe(false);

  rerender(<TargetPanel scanning />);

  expect(runButton().disabled).toBe(true);
  expect(screen.getByText("Running now.")).toBeTruthy();
});

test("a second click while the start request is in flight starts only one scan", async () => {
  const requests: RecordedRequest[] = [];
  let finishStart: (response: Response) => void = () => {};
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const request: RecordedRequest = { url: String(input), init: init ?? {} };
      requests.push(request);
      if (request.url === FIXTURES_URL) return Promise.resolve(jsonResponse(FIXTURES));
      return new Promise<Response>((resolve) => {
        finishStart = resolve;
      });
    }),
  );
  render(<TargetPanel />);
  await screen.findByRole("list", { name: "Sample apps" });
  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });

  fireEvent.click(runButton());
  expect(runButton().disabled).toBe(true);
  fireEvent.click(runButton());

  expect(requests.filter((request) => request.url === "/api/v1/scans")).toHaveLength(1);

  finishStart(jsonResponse(SCAN, 202));
  await waitFor(() => expect(runButton().disabled).toBe(false));
});

test("shows the API error when starting a scan fails with 503", async () => {
  fakeServer({
    scan: () => jsonResponse({ detail: "too many scans are waiting" }, 503, { "Retry-After": "5" }),
  });
  await renderPanel();
  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });

  fireEvent.click(runButton());

  const alert = await screen.findByText("The service is busy. Try again in 5 seconds.");
  expect(alert.getAttribute("role")).toBe("alert");
  expect(runButton().disabled).toBe(false);
});

test("shows the API notice when starting a scan fails with 413", async () => {
  fakeServer({
    scan: () =>
      jsonResponse({ detail: "the request body is larger than 32768 bytes" }, 413),
  });
  await renderPanel();
  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });

  fireEvent.click(runButton());

  const alert = await screen.findByText("the request body is larger than 32768 bytes");
  expect(alert.getAttribute("role")).toBe("alert");
  expect(runButton().disabled).toBe(false);
});

test("unmount aborts the fixture request", async () => {
  let signal: AbortSignal | undefined;
  vi.stubGlobal(
    "fetch",
    vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      signal = init?.signal ?? undefined;
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () =>
          reject(new DOMException("The operation was aborted.", "AbortError")),
        );
      });
    }),
  );

  const { unmount } = render(<TargetPanel />);
  expect(signal?.aborted).toBe(false);

  unmount();

  expect(signal?.aborted).toBe(true);
});

test("shows a stored COMPLETED answer from the POST without polling GET", async () => {
  const requests: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      requests.push(url);
      if (url === FIXTURES_URL) return jsonResponse(FIXTURES);
      if (url === "/api/v1/scans" && init?.method === "POST") {
        return jsonResponse(RECORDED, 202);
      }
      return jsonResponse({ detail: "not found" }, 404);
    }),
  );
  render(<Playground />);
  await screen.findByRole("list", { name: "Sample apps" });

  fireEvent.click(screen.getByRole("button", { name: /Invoice IDOR/ }));
  fireEvent.click(screen.getByRole("button", { name: "Run security gate" }));

  expect(
    await screen.findByRole("heading", { name: "Exploit proven, verified patch ready" }),
  ).toBeTruthy();
  expect(requests.filter((url) => url.startsWith(`/api/v1/scans/`))).toEqual([]);
  expect(screen.queryByText(/no longer available/)).toBeNull();
});
