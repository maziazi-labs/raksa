import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import type { ScanRequest, ScanResponse } from "../api/schema";
import {
  FIXTURES_URL,
  MAX_REQUEST_BYTES,
  TargetPanel,
  buildScanRequest,
  bundleCost,
  byteLength,
  formatBytes,
} from "./Target";
import type { FixtureSummary, TargetPanelProps } from "./Target";

const FIXTURES: FixtureSummary[] = [
  {
    id: "idor-invoice",
    title: "Invoice IDOR",
    summary: "Tenant A reads tenant B's invoice, including the canary in the note.",
    vuln_class: "idor",
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n@app.get("/invoices/{id}")\ndef read(id: int):\n    return {}\n',
  },
  {
    id: "benign-echo",
    title: "Benign echo",
    summary: "Returns the query string unchanged.",
    vuln_class: null,
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n',
  },
];

const SCAN: ScanResponse = { scan_id: "scan-1", status: "QUEUED", stages: [] };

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
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  return view;
}

function editor(): HTMLTextAreaElement {
  return screen.getByLabelText("FastAPI file (app.py)") as HTMLTextAreaElement;
}

function runButton(): HTMLButtonElement {
  return screen.getByRole("button", { name: "Run security gate" }) as HTMLButtonElement;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("lists fixtures with class and description, and one click shows its source", async () => {
  const server = fakeServer();
  await renderPanel();

  expect(server.requests.map((request) => request.url)).toEqual([FIXTURES_URL]);
  const idor = screen.getByRole("button", { name: /Invoice IDOR/ });
  expect(idor.textContent).toContain("IDOR");
  expect(idor.textContent).toContain("Tenant A reads tenant B's invoice");
  const benign = screen.getByRole("button", { name: /Benign echo/ });
  expect(benign.textContent).toContain("Benign");
  expect(benign.textContent).toContain("Returns the query string unchanged.");
  expect(screen.getByText(/vulnerable on purpose/)).toBeTruthy();
  expect(editor().value).toBe("");

  fireEvent.click(idor);

  expect(editor().value).toBe(FIXTURES[0]?.source);
  expect(idor.getAttribute("aria-pressed")).toBe("true");
  expect(benign.getAttribute("aria-pressed")).toBe("false");
  expect(runButton().disabled).toBe(false);
});

test("submitting a selected fixture posts its id, not its source", async () => {
  const server = fakeServer();
  const onScanStarted = vi.fn();
  await renderPanel({ onScanStarted });

  fireEvent.click(screen.getByRole("button", { name: /Invoice IDOR/ }));
  fireEvent.click(runButton());

  await waitFor(() => expect(onScanStarted).toHaveBeenCalledWith(SCAN));
  const post = server.requests.find((request) => request.url === "/api/v1/scans");
  expect(post?.init.method).toBe("POST");
  expect(JSON.parse(String(post?.init.body))).toEqual({ fixture_id: "idor-invoice" });
  expect(screen.getByText("Scan scan-1 started.")).toBeTruthy();
});

test("submitting pasted code posts the FastAPI bundle", async () => {
  const server = fakeServer();
  const onScanStarted = vi.fn();
  await renderPanel({ onScanStarted });
  const source = 'from fastapi import FastAPI\n\napp = FastAPI()\n@app.get("/")\ndef root():\n    return {"ok": True}\n';

  fireEvent.change(editor(), { target: { value: source } });
  fireEvent.click(runButton());

  await waitFor(() => expect(onScanStarted).toHaveBeenCalledWith(SCAN));
  const post = server.requests.find((request) => request.url === "/api/v1/scans");
  expect(JSON.parse(String(post?.init.body))).toEqual({
    bundle: { files: { "app.py": source }, entry_file: "app.py" },
  });
});

test("editing a selected fixture switches to a custom bundle", async () => {
  const server = fakeServer();
  await renderPanel();
  fireEvent.click(screen.getByRole("button", { name: /Invoice IDOR/ }));
  const source = 'from fastapi import FastAPI\napp = FastAPI()\n';

  fireEvent.change(editor(), { target: { value: source } });
  expect(screen.getByRole("button", { name: /Invoice IDOR/ }).getAttribute("aria-pressed")).toBe(
    "false",
  );
  fireEvent.click(runButton());

  await waitFor(() =>
    expect(server.requests.filter((request) => request.url === "/api/v1/scans")).toHaveLength(1),
  );
  const post = server.requests.find((request) => request.url === "/api/v1/scans");
  expect(JSON.parse(String(post?.init.body))).toEqual({
    bundle: { files: { "app.py": source }, entry_file: "app.py" },
  });
});

test("pasting past the 32 KB limit shows the overage and disables the run button", async () => {
  const server = fakeServer();
  await renderPanel();
  const tooLarge = "a".repeat(MAX_REQUEST_BYTES);
  const expectedBytes = bundleCost(buildScanRequest(tooLarge, null));

  fireEvent.change(editor(), { target: { value: tooLarge } });

  expect(expectedBytes).toBeGreaterThan(MAX_REQUEST_BYTES);
  const alert = screen.getByRole("alert");
  expect(alert.textContent).toContain(
    `Too large: ${formatBytes(expectedBytes)} bytes is ${formatBytes(expectedBytes - MAX_REQUEST_BYTES)} bytes over the 32 KB limit.`,
  );
  expect(screen.getByText(new RegExp(`Bundle cost: ${formatBytes(expectedBytes)} / 32,768`))).toBeTruthy();
  expect(runButton().disabled).toBe(true);

  fireEvent.click(runButton());
  expect(server.requests.filter((request) => request.url === "/api/v1/scans")).toHaveLength(0);
});

test("the byte counter counts UTF-8 bytes, not characters", async () => {
  fakeServer();
  await renderPanel();
  const source = "é";

  fireEvent.change(editor(), { target: { value: source } });

  expect(source.length).toBe(1);
  expect(byteLength(source)).toBe(2);
  expect(screen.getByText(/Source: 2 bytes/)).toBeTruthy();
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

test("exactly 32 KB is allowed and one byte more is not", async () => {
  fakeServer();
  await renderPanel();
  const overhead = bundleCost(buildScanRequest("", null));
  const exact = "a".repeat(MAX_REQUEST_BYTES - overhead);
  expect(bundleCost(buildScanRequest(exact, null))).toBe(MAX_REQUEST_BYTES);

  fireEvent.change(editor(), { target: { value: exact } });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(runButton().disabled).toBe(false);

  fireEvent.change(editor(), { target: { value: exact + "a" } });
  expect(screen.getByRole("alert").textContent).toContain(
    `Too large: ${formatBytes(MAX_REQUEST_BYTES + 1)} bytes is 1 byte over the 32 KB limit.`,
  );
  expect(runButton().disabled).toBe(true);
});

test("Run security gate stays disabled while a scan runs", async () => {
  fakeServer();
  const { rerender } = await renderPanel();
  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });
  expect(runButton().disabled).toBe(false);

  rerender(<TargetPanel scanning />);

  expect(runButton().disabled).toBe(true);
  expect(screen.getByText("A scan is running.")).toBeTruthy();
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
  await screen.findByRole("button", { name: /Invoice IDOR/ });
  fireEvent.change(editor(), { target: { value: "app = FastAPI()" } });

  fireEvent.click(runButton());
  expect(runButton().disabled).toBe(true);
  fireEvent.click(runButton());

  expect(requests.filter((request) => request.url === "/api/v1/scans")).toHaveLength(1);

  finishStart(jsonResponse(SCAN, 202));
  await waitFor(() => expect(runButton().disabled).toBe(false));
});

test("shows the API error when starting a scan fails", async () => {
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

test("shows an error when the fixture list cannot be loaded", async () => {
  fakeServer({ fixturesStatus: 503 });

  render(<TargetPanel />);

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("The fixture list could not be loaded (HTTP 503).");
  expect(editor().value).toBe("");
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
  expect(alert.textContent).toBe(
    "The fixture list from the Raksa API was not in the expected shape.",
  );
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
