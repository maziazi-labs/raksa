import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import patchedRaw from "../test/responses/patched.json?raw";
import noSandboxRaw from "../test/responses/no-sandbox.json?raw";
import type { FixtureSummary, ScanResponse, StageTrace } from "../api/schema";
import { Playground } from "../pages/Playground";
import { RunningPanel, finishedStages, formatElapsed, wovenColumns } from "./RunningPanel";

interface Recording {
  response: ScanResponse;
}

const PATCHED = (JSON.parse(patchedRaw) as Recording).response;
const NO_SANDBOX = (JSON.parse(noSandboxRaw) as Recording).response;

const STAGES = ["recon", "attack", "remediation", "verification", "ledger"] as const;

function stagesWith(statuses: StageTrace["status"][]): StageTrace[] {
  return STAGES.map((stage, index) => {
    const recorded = PATCHED.stages?.find((trace) => trace.stage === stage);
    const status = statuses[index] ?? "PENDING";
    return {
      stage,
      status,
      detail: status === "PENDING" ? null : (recorded?.detail ?? null),
      latency_ms: status === "COMPLETED" ? (recorded?.latency_ms ?? null) : null,
      model: recorded?.model ?? null,
    };
  });
}

/** A running scan derived from the recorded `patched` response. */
function running(overrides: Partial<ScanResponse> = {}): ScanResponse {
  return {
    ...PATCHED,
    status: "RUNNING",
    verdict: null,
    stages: stagesWith(["COMPLETED", "RUNNING", "PENDING", "PENDING", "PENDING"]),
    ...overrides,
  };
}

function rows(): HTMLElement[] {
  return screen
    .getAllByRole("listitem")
    .filter((item) => item.hasAttribute("data-stage")) as HTMLElement[];
}

function row(stage: string): HTMLElement {
  const found = rows().find((item) => item.getAttribute("data-stage") === stage);
  if (!found) throw new Error(`no row for stage ${stage}`);
  return found;
}

function cloth(): SVGSVGElement {
  const svg = document.querySelector("svg[data-finished]");
  if (!(svg instanceof SVGSVGElement)) throw new Error("no running cloth");
  return svg;
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("shows the five stages in order with their real status and detail", () => {
  render(<RunningPanel scan={running()} targetTitle="Invoice IDOR" />);

  expect(
    screen.getByRole("heading", { name: "Running the gate on Invoice IDOR" }),
  ).toBeTruthy();
  expect(rows().map((item) => item.getAttribute("data-stage"))).toEqual([...STAGES]);
  expect(
    rows().map((item) => item.getAttribute("data-status")),
  ).toEqual(["COMPLETED", "RUNNING", "PENDING", "PENDING", "PENDING"]);

  expect(row("recon").textContent).toContain("2 routes, 1 sinks");
  expect(row("recon").textContent).toContain("done");
  expect(row("attack").textContent).toContain("2 captured a canary");
  expect(row("attack").textContent).toContain("running");
  expect(row("remediation").textContent).toContain("Waits for a proven exploit");
  expect(row("remediation").textContent).toContain("waiting");
  expect(row("verification").textContent).toContain("Replays the attack in sandbox 2");
  expect(row("ledger").textContent).toContain("Records the result");

  expect(screen.getByText("Elapsed: 0s")).toBeTruthy();
  expect(screen.queryByText(/This takes about 15 seconds/)).toBeNull();
});

test("a failed stage and skipped stages show their own status and the recorded detail", () => {
  render(
    <RunningPanel
      scan={{ ...NO_SANDBOX, status: "FAILED" }}
      targetTitle="Invoice IDOR"
    />,
  );

  expect(screen.getByRole("heading", { name: "The scan failed" })).toBeTruthy();
  expect(row("recon").getAttribute("data-status")).toBe("COMPLETED");
  expect(row("attack").getAttribute("data-status")).toBe("FAILED");
  expect(row("attack").textContent).toContain("failed");
  expect(row("attack").textContent).toContain("no sandbox is available");
  for (const stage of ["remediation", "verification"]) {
    expect(row(stage).getAttribute("data-status")).toBe("SKIPPED");
    expect(row(stage).textContent).toContain("skipped");
    expect(row(stage).textContent).toContain("no sandbox is available");
  }
  expect(row("ledger").textContent).toContain("done");
  // Only the two COMPLETED stages are woven; skipped stages did not finish.
  expect(finishedStages(NO_SANDBOX)).toBe(2);
  expect(cloth().getAttribute("data-finished")).toBe("2");
});

test("weaves one part of the cloth per COMPLETED stage and only from the API status", () => {
  const { rerender } = render(<RunningPanel scan={running({ stages: stagesWith([]) })} />);
  expect(cloth().getAttribute("data-finished")).toBe("0");
  expect(cloth().getAttribute("data-woven-columns")).toBe("0");
  expect(cloth().querySelectorAll("path")).toHaveLength(1);

  let previous = 0;
  for (let completed = 1; completed <= 5; completed += 1) {
    const statuses = STAGES.map((_, index) =>
      index < completed ? "COMPLETED" : "PENDING",
    ) as StageTrace["status"][];
    rerender(<RunningPanel scan={running({ stages: stagesWith(statuses) })} />);
    const woven = Number(cloth().getAttribute("data-woven-columns"));
    expect(cloth().getAttribute("data-finished")).toBe(String(completed));
    expect(woven).toBeGreaterThan(previous);
    previous = woven;
  }
  expect(previous).toBe(53);
  expect(cloth().querySelectorAll("path")).toHaveLength(4);

  expect(wovenColumns(0)).toBe(0);
  expect(formatElapsed(0)).toBe("0s");
  expect(formatElapsed(59)).toBe("59s");
  expect(formatElapsed(60)).toBe("1m 00s");
  expect(formatElapsed(125)).toBe("2m 05s");
});

test("the cloth never moves on a timer: only elapsed time changes while the clock runs", () => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-31T10:00:00Z"));
  render(<RunningPanel scan={running()} targetTitle="Invoice IDOR" />);

  const before = cloth().outerHTML;
  act(() => {
    vi.advanceTimersByTime(5000);
  });

  expect(screen.getByText("Elapsed: 5s")).toBeTruthy();
  expect(cloth().outerHTML).toBe(before);
  expect(cloth().getAttribute("data-finished")).toBe("1");
});

test("elapsed time counts seconds from the running layout", () => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-31T10:00:00Z"));
  render(<RunningPanel scan={running()} targetTitle="Invoice IDOR" />);

  expect(screen.getByText("Elapsed: 0s")).toBeTruthy();
  act(() => {
    vi.advanceTimersByTime(1000);
  });
  expect(screen.getByText("Elapsed: 1s")).toBeTruthy();
  act(() => {
    vi.advanceTimersByTime(61_000);
  });
  expect(screen.getByText("Elapsed: 1m 02s")).toBeTruthy();
});

test("only the RUNNING stage carries the shuttle thread", () => {
  const { rerender } = render(<RunningPanel scan={running()} targetTitle="Invoice IDOR" />);
  expect(row("attack").querySelector(".m-shuttle")).toBeTruthy();
  expect(row("recon").querySelector(".m-shuttle")).toBeNull();
  expect(row("remediation").querySelector(".m-shuttle")).toBeNull();

  rerender(
    <RunningPanel
      scan={running({ status: "QUEUED", stages: [] })}
      targetTitle="Invoice IDOR"
    />,
  );
  expect(screen.getByRole("status").textContent).toBe("Waiting for a free slot.");
  expect(document.querySelector(".m-shuttle")).toBeNull();
  expect(rows().every((item) => item.getAttribute("data-status") === "PENDING")).toBe(true);
  expect(cloth().getAttribute("data-finished")).toBe("0");
});

test("pasted code is named your file when no sample title is known", () => {
  render(<RunningPanel scan={running()} />);
  expect(screen.getByRole("heading", { name: "Running the gate on your file" })).toBeTruthy();
  cleanup();
  render(<RunningPanel scan={running()} targetTitle="  " />);
  expect(screen.getByRole("heading", { name: "Running the gate on your file" })).toBeTruthy();
});

const FIXTURES: FixtureSummary[] = [
  {
    id: "idor-invoice",
    title: "Invoice IDOR",
    summary: "Tenant A reads tenant B's invoice.",
    vuln_class: "idor",
    source: "from fastapi import FastAPI\n",
  },
];

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function stubViewport(matches: boolean) {
  vi.stubGlobal(
    "matchMedia",
    vi.fn((query: string) => ({
      matches,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    })),
  );
}

function playgroundServer() {
  const getCalls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/fixtures") return jsonResponse(FIXTURES);
      if (url === "/api/v1/scans" && init?.method === "POST") {
        return jsonResponse({ ...PATCHED, scan_id: "run-1", status: "QUEUED", stages: [] }, 202);
      }
      if (url.startsWith("/api/v1/scans/")) {
        getCalls.push(url);
        return jsonResponse(running({ scan_id: "run-1" }));
      }
      return jsonResponse({ detail: "not found" }, 404);
    }),
  );
  return getCalls;
}

async function startFromPlayground() {
  fireEvent.click(await screen.findByRole("button", { name: /Invoice IDOR/ }));
  fireEvent.click(screen.getByRole("button", { name: "Run security gate" }));
}

test("below 1024px, starting a scan moves focus to the result", async () => {
  stubViewport(false);
  playgroundServer();
  render(<Playground />);

  await startFromPlayground();

  await waitFor(() => expect(document.activeElement).toBe(document.getElementById("result")));
  expect(
    await screen.findByRole("heading", { name: "Running the gate on Invoice IDOR" }),
  ).toBeTruthy();
  expect(within(document.getElementById("result") as HTMLElement).getByRole("list", { name: "Stages" })).toBeTruthy();
});

test("from 1024px, starting a scan does not move focus away from the input", async () => {
  stubViewport(true);
  playgroundServer();
  render(<Playground />);

  await startFromPlayground();

  await screen.findByRole("heading", { name: "Running the gate on Invoice IDOR" });
  expect(document.activeElement).not.toBe(document.getElementById("result"));
});

test("keeps the running layout under a transient polling error", async () => {
  stubViewport(true);
  let polls = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/fixtures") return jsonResponse(FIXTURES);
      if (url === "/api/v1/scans" && init?.method === "POST") {
        return jsonResponse({ ...PATCHED, scan_id: "run-1", status: "QUEUED", stages: [] }, 202);
      }
      if (url.startsWith("/api/v1/scans/")) {
        polls += 1;
        return polls === 2
          ? jsonResponse({ detail: "service unavailable" }, 500)
          : jsonResponse(running({ scan_id: "run-1" }));
      }
      return jsonResponse({ detail: "not found" }, 404);
    }),
  );
  render(<Playground />);

  await startFromPlayground();

  expect(
    await screen.findByRole("heading", { name: "Running the gate on Invoice IDOR" }),
  ).toBeTruthy();
  const alert = await screen.findByRole("alert", undefined, { timeout: 3000 });
  expect(alert.textContent).toContain("Could not load this scan");
  expect(screen.getByRole("heading", { name: "Running the gate on Invoice IDOR" })).toBeTruthy();
  expect(cloth().getAttribute("data-finished")).toBe("1");
  expect(screen.getByRole("heading", { name: "No verdict yet" })).toBeTruthy();
});

test("uses the running layout for a FAILED scan from Playground", async () => {
  stubViewport(true);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/fixtures") return jsonResponse(FIXTURES);
      if (url === "/api/v1/scans" && init?.method === "POST") {
        return jsonResponse({ ...PATCHED, scan_id: "run-1", status: "QUEUED", stages: [] }, 202);
      }
      if (url.startsWith("/api/v1/scans/")) {
        return jsonResponse({ ...NO_SANDBOX, scan_id: "run-1", status: "FAILED" });
      }
      return jsonResponse({ detail: "not found" }, 404);
    }),
  );
  render(<Playground />);

  await startFromPlayground();

  expect(await screen.findByRole("heading", { name: "The scan failed" })).toBeTruthy();
  expect(row("attack").getAttribute("data-status")).toBe("FAILED");
  expect(row("remediation").textContent).toContain("skipped");
  expect(cloth().getAttribute("data-finished")).toBe("2");
  expect(screen.queryByRole("region", { name: "Trace table" })).toBeTruthy();
});
