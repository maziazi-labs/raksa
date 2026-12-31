import { act, cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { useScan } from "../api";
import type { ScanResponse, StageTrace } from "../api/schema";
import { TracePanel } from "./TracePanel";

const ALL_STAGES: StageTrace["stage"][] = [
  "recon",
  "attack",
  "remediation",
  "verification",
  "ledger",
];

function stage(
  name: StageTrace["stage"],
  status: StageTrace["status"],
  extra: Partial<Omit<StageTrace, "stage" | "status">> = {},
): StageTrace {
  return { stage: name, status, ...extra };
}

function scan(overrides: Partial<ScanResponse> = {}): ScanResponse {
  return {
    scan_id: "scan-1",
    status: "RUNNING",
    stages: [],
    ...overrides,
  };
}

function rowFor(stageName: StageTrace["stage"]): HTMLElement {
  const row = screen
    .getAllByRole("row")
    .find((candidate) => candidate.getAttribute("data-stage") === stageName);
  if (!row) throw new Error(`no row for stage ${stageName}`);
  return row;
}

/** Bar, latency, model, input tokens and output tokens of a stage row. */
function dataCells(stageName: StageTrace["stage"]): string[] {
  const row = rowFor(stageName);
  return [
    row.querySelector('[data-bar="true"]') ? "bar" : "",
    row.querySelector('[data-cell="latency"]')?.textContent ?? "",
    row.querySelector("[data-model]")?.getAttribute("data-model") ?? "",
    row.querySelector("[data-input-tokens]")?.getAttribute("data-input-tokens") ?? "",
    row.querySelector("[data-output-tokens]")?.getAttribute("data-output-tokens") ?? "",
  ];
}

function stageOrder(): (string | null)[] {
  return screen
    .getAllByRole("rowheader")
    .map((header) => header.closest("tr")?.getAttribute("data-stage") ?? null);
}

function liveRegion(): HTMLElement {
  return screen.getByRole("status");
}

afterEach(cleanup);

test("renders a running trace: five stages with status, latency, model and tokens", () => {
  render(
    <TracePanel
      scan={scan({
        status: "RUNNING",
        execution_mode: "LIVE_DOCKER_SANDBOX",
        stages: [
          stage("recon", "COMPLETED", {
            latency_ms: 120,
            model: "test-model",
            input_tokens: 1500,
            output_tokens: 200,
            detail: "12 endpoints found",
          }),
          stage("attack", "RUNNING", {
            latency_ms: 340,
            model: "test-model",
            input_tokens: 400,
            output_tokens: 0,
            detail: "attempt 1",
          }),
          stage("remediation", "PENDING"),
          stage("verification", "PENDING"),
          stage("ledger", "PENDING"),
        ],
      })}
    />,
  );

  expect(screen.getByRole("region", { name: "Trace" })).toBeTruthy();
  expect(stageOrder()).toEqual(ALL_STAGES);

  expect(within(rowFor("recon")).getByText("COMPLETED")).toBeTruthy();
  expect(dataCells("recon").slice(1)).toEqual(["120 ms", "test-model", "1500", "200"]);
  expect(screen.getByText("12 endpoints found")).toBeTruthy();

  expect(within(rowFor("attack")).getByText("RUNNING")).toBeTruthy();
  expect(dataCells("attack").slice(1)).toEqual(["340 ms", "test-model", "400", "0"]);
  expect(screen.getByText("attempt 1")).toBeTruthy();

  expect(within(rowFor("remediation")).getByText("PENDING")).toBeTruthy();
  expect(within(rowFor("ledger")).getByText("PENDING")).toBeTruthy();

  expect(screen.getByText("LIVE_DOCKER_SANDBOX")).toBeTruthy();
  expect(screen.getByText(/The target ran in a local Docker container/)).toBeTruthy();
});

test("explains what every stage does next to the values the API reported", () => {
  render(<TracePanel scan={scan({ stages: [stage("recon", "RUNNING")] })} />);

  expect(within(rowFor("recon")).getByText(/Finds routes and dangerous calls/)).toBeTruthy();
  expect(within(rowFor("attack")).getByText(/planted secret in a response/)).toBeTruthy();
  expect(within(rowFor("remediation")).getByText(/Proposes a patch/)).toBeTruthy();
  expect(within(rowFor("verification")).getByText(/fresh sandbox/)).toBeTruthy();
  expect(within(rowFor("ledger")).getByText(/hash-chained audit log/)).toBeTruthy();
});

test("renders a skipped trace and its detail", () => {
  render(
    <TracePanel
      scan={scan({
        status: "COMPLETED",
        execution_mode: "LIVE_DOCKER_SANDBOX",
        stages: [
          stage("recon", "COMPLETED", { latency_ms: 80 }),
          stage("attack", "COMPLETED", {
            latency_ms: 210,
            model: "test-model",
            input_tokens: 900,
            output_tokens: 120,
          }),
          stage("remediation", "SKIPPED", { detail: "no exploit was confirmed" }),
          stage("verification", "SKIPPED", { detail: "no exploit was confirmed" }),
          stage("ledger", "COMPLETED", { latency_ms: 12 }),
        ],
      })}
    />,
  );

  for (const name of ["remediation", "verification"] as const) {
    expect(within(rowFor(name)).getByText("SKIPPED")).toBeTruthy();
    expect(within(rowFor(name)).getByText("no exploit was confirmed")).toBeTruthy();
    // A skipped stage has no measurement, so the cells stay empty.
    expect(dataCells(name).slice(1)).toEqual(["", "", "", ""]);
  }
});

test("renders a failed trace with its detail and never guesses missing values", () => {
  render(
    <TracePanel
      scan={scan({
        status: "FAILED",
        execution_mode: "LIVE_DOCKER_SANDBOX",
        stages: [
          stage("recon", "COMPLETED", { latency_ms: 80 }),
          stage("attack", "FAILED", {
            latency_ms: 350,
            detail: "the target did not start in the sandbox",
          }),
          stage("remediation", "SKIPPED", { detail: "the scan ended before this stage" }),
          stage("verification", "SKIPPED", { detail: "the scan ended before this stage" }),
          stage("ledger", "COMPLETED", { latency_ms: 5 }),
        ],
      })}
    />,
  );

  expect(within(rowFor("attack")).getByText("FAILED")).toBeTruthy();
  expect(screen.getByText("the target did not start in the sandbox")).toBeTruthy();
  // The stage failed before any model call: model and tokens stay empty.
  expect(dataCells("attack").slice(1)).toEqual(["350 ms", "", "", ""]);
  expect(screen.queryByText("0 ms")).toBeNull();
  expect(screen.queryByText("0")).toBeNull();
});

test("renders a degraded trace differently and shows its reason", () => {
  render(
    <TracePanel
      scan={scan({
        scan_id: "scan-degraded",
        status: "COMPLETED",
        verdict: "ERROR_DEGRADED",
        execution_mode: "DEGRADED_STATIC_ONLY",
        degraded_reason: "UNSEEDABLE_DYNAMIC_CHECK",
        stages: [
          stage("recon", "COMPLETED", { latency_ms: 70 }),
          stage("attack", "FAILED", { detail: "the target cannot be seeded" }),
          stage("remediation", "SKIPPED", { detail: "the target cannot be seeded" }),
          stage("verification", "SKIPPED", { detail: "the target cannot be seeded" }),
          stage("ledger", "COMPLETED", { latency_ms: 8 }),
        ],
      })}
    />,
  );

  const panel = screen.getByRole("region", { name: "Trace" });
  expect(panel.getAttribute("data-degraded")).toBe("true");
  expect(panel.className).toContain("border-notice-field");

  expect(screen.getByText("DEGRADED_STATIC_ONLY")).toBeTruthy();
  expect(screen.getByText("UNSEEDABLE_DYNAMIC_CHECK")).toBeTruthy();
  expect(screen.getByText(/the test secret could not be placed in the app/)).toBeTruthy();
  expect(screen.getByText(/The target did not run: no sandbox was used/)).toBeTruthy();
  expect(screen.getByText(/Degraded static-only run/)).toBeTruthy();
});

test("a degraded run without a degraded_reason does not invent one", () => {
  render(
    <TracePanel
      scan={scan({
        status: "COMPLETED",
        verdict: "ERROR_DEGRADED",
        execution_mode: "DEGRADED_STATIC_ONLY",
        degraded_reason: null,
        stages: [stage("recon", "COMPLETED", { latency_ms: 70 })],
      })}
    />,
  );

  expect(screen.getByText(/Degraded static-only run/)).toBeTruthy();
  expect(screen.queryByText(/Reason:/)).toBeNull();
});

test("a live run is not marked degraded and has no degraded banner", () => {
  render(
    <TracePanel
      scan={scan({
        execution_mode: "LIVE_DAYTONA_SANDBOX",
        stages: [stage("recon", "RUNNING")],
      })}
    />,
  );

  const panel = screen.getByRole("region", { name: "Trace" });
  expect(panel.getAttribute("data-degraded")).toBe("false");
  expect(panel.className).not.toContain("border-notice-field");
  expect(screen.getByText("LIVE_DAYTONA_SANDBOX")).toBeTruthy();
  expect(screen.getByText(/The target ran in a Daytona cloud sandbox/)).toBeTruthy();
  expect(screen.queryByText(/Degraded static-only run/)).toBeNull();
});

test("omits the execution mode badge when the API sent no execution mode", () => {
  render(<TracePanel scan={scan({ execution_mode: null })} />);

  expect(screen.queryByText(/LIVE_|DEGRADED_/)).toBeNull();
  expect(screen.getByRole("region", { name: "Trace" }).getAttribute("data-degraded")).toBe(
    "false",
  );
});

test("keeps zero latency and zero tokens, and leaves missing values empty", () => {
  render(
    <TracePanel
      scan={scan({
        stages: [
          stage("recon", "RUNNING", {
            latency_ms: 0,
            model: null,
            input_tokens: 0,
            output_tokens: null,
          }),
          stage("attack", "PENDING", {
            latency_ms: null,
            model: null,
            input_tokens: null,
            output_tokens: null,
          }),
        ],
      })}
    />,
  );

  expect(dataCells("recon").slice(1)).toEqual(["0 ms", "", "0", ""]);
  // Stages the API did not report are still shown, with empty cells.
  expect(dataCells("ledger")).toEqual(["", "", "", "", ""]);
  expect(within(rowFor("attack")).getByText("PENDING")).toBeTruthy();
  expect(screen.getAllByText("PENDING")).toHaveLength(1);
});

test("a null scan shows the five stages empty and no badge", () => {
  render(<TracePanel scan={null} />);

  expect(stageOrder()).toEqual(ALL_STAGES);
  for (const name of ALL_STAGES) {
    expect(dataCells(name)).toEqual(["", "", "", "", ""]);
  }
  expect(screen.queryByText(/LIVE_|DEGRADED_/)).toBeNull();
  expect(liveRegion().textContent).toBe("");
});

test("keeps the pipeline order when the API lists the stages out of order", () => {
  render(
    <TracePanel
      scan={scan({
        stages: [
          stage("ledger", "PENDING"),
          stage("verification", "PENDING"),
          stage("remediation", "PENDING"),
          stage("attack", "PENDING"),
          stage("recon", "RUNNING"),
        ],
      })}
    />,
  );

  expect(stageOrder()).toEqual(ALL_STAGES);
});

test("keeps the scrollable table reachable by keyboard", () => {
  render(<TracePanel scan={scan({ stages: [stage("recon", "RUNNING")] })} />);

  const tableRegion = screen.getByRole("region", { name: "Trace table" });
  expect(tableRegion.getAttribute("tabindex")).toBe("0");
});

test("renders an unknown execution mode or status without crashing or inventing text", () => {
  const unknown = {
    scan_id: "scan-3",
    status: "RUNNING",
    execution_mode: "LIVE_FUTURE_SANDBOX",
    stages: [{ stage: "recon", status: "WAITING" }],
  } as unknown as ScanResponse;
  render(<TracePanel scan={unknown} />);

  expect(screen.getByText("LIVE_FUTURE_SANDBOX")).toBeTruthy();
  expect(within(rowFor("recon")).getByText("WAITING")).toBeTruthy();
  // The unknown mode gets no invented description.
  expect(screen.queryByText(/The target ran|The target did not run/)).toBeNull();
});

test("renders an unknown degraded reason with the raw code and no invented sentence", () => {
  const unknown = {
    scan_id: "scan-4",
    status: "COMPLETED",
    verdict: "ERROR_DEGRADED",
    execution_mode: "DEGRADED_STATIC_ONLY",
    degraded_reason: "FUTURE_REASON",
    stages: [],
  } as unknown as ScanResponse;
  render(<TracePanel scan={unknown} />);

  expect(screen.getByText("FUTURE_REASON")).toBeTruthy();
  expect(screen.queryByText(/undefined/)).toBeNull();
});

test("renders detail and model as text, never as HTML", () => {
  const detail = '<img src=x onerror="alert(1)">';
  const model = "<script>alert(1)</script>";
  render(
    <TracePanel
      scan={scan({
        stages: [stage("recon", "RUNNING", { detail, model })],
      })}
    />,
  );

  expect(screen.getByText(detail)).toBeTruthy();
  expect(screen.getByText(model)).toBeTruthy();
  expect(document.querySelector("img")).toBeNull();
  expect(document.querySelector("script")).toBeNull();
});

test("announces status changes once and stays quiet when a poll repeats the same scan", () => {
  const first = scan({
    status: "RUNNING",
    stages: [
      stage("recon", "RUNNING"),
      stage("attack", "PENDING"),
      stage("remediation", "PENDING"),
      stage("verification", "PENDING"),
      stage("ledger", "PENDING"),
    ],
  });
  const { rerender } = render(<TracePanel scan={first} />);
  const live = liveRegion();
  expect(live.getAttribute("aria-live")).toBe("polite");
  expect(live.getAttribute("aria-atomic")).toBe("true");
  expect(live.textContent).toBe("");

  // The next poll returns the same values in a new object: nothing is announced.
  rerender(<TracePanel scan={{ ...first }} />);
  expect(live.textContent).toBe("");

  // recon finishes and attack starts in one poll: both changes are announced once.
  const second = scan({
    status: "RUNNING",
    stages: [
      stage("recon", "COMPLETED", { latency_ms: 100 }),
      stage("attack", "RUNNING"),
      stage("remediation", "PENDING"),
      stage("verification", "PENDING"),
      stage("ledger", "PENDING"),
    ],
  });
  rerender(<TracePanel scan={second} />);
  expect(live.textContent).toBe("Stage recon: COMPLETED. Stage attack: RUNNING.");

  // Another unchanged poll keeps the same text and does not repeat the announcement.
  rerender(<TracePanel scan={{ ...second }} />);
  expect(live.textContent).toBe("Stage recon: COMPLETED. Stage attack: RUNNING.");
});

test("announces failed and skipped stages, the scan status and a degraded mode", () => {
  const first = scan({
    status: "RUNNING",
    execution_mode: "LIVE_DOCKER_SANDBOX",
    stages: [
      stage("recon", "COMPLETED"),
      stage("attack", "RUNNING"),
      stage("remediation", "PENDING"),
      stage("verification", "PENDING"),
      stage("ledger", "PENDING"),
    ],
  });
  const { rerender } = render(<TracePanel scan={first} />);

  const failed = scan({
    status: "FAILED",
    verdict: "ERROR_DEGRADED",
    execution_mode: "DEGRADED_STATIC_ONLY",
    degraded_reason: "SANDBOX_UNAVAILABLE",
    stages: [
      stage("recon", "COMPLETED"),
      stage("attack", "FAILED"),
      stage("remediation", "SKIPPED"),
      stage("verification", "SKIPPED"),
      stage("ledger", "FAILED"),
    ],
  });
  rerender(<TracePanel scan={failed} />);

  expect(liveRegion().textContent).toBe(
    "Scan status: FAILED. Stage attack: FAILED. Stage remediation: SKIPPED. " +
      "Stage verification: SKIPPED. Stage ledger: FAILED. " +
      "Execution mode: DEGRADED_STATIC_ONLY. Degraded reason: SANDBOX_UNAVAILABLE.",
  );

  // A new scan id starts over and clears the old announcement.
  rerender(
    <TracePanel
      scan={scan({
        scan_id: "scan-2",
        status: "QUEUED",
        stages: [stage("recon", "PENDING")],
      })}
    />,
  );
  expect(liveRegion().textContent).toBe("");
});

test("a poll that changes only latency, model, tokens or detail stays silent", () => {
  const first = scan({
    status: "RUNNING",
    stages: [
      stage("recon", "COMPLETED", {
        latency_ms: 90,
        model: "model-a",
        input_tokens: 100,
        output_tokens: 10,
        detail: "step one",
      }),
      stage("attack", "RUNNING"),
    ],
  });
  const { rerender } = render(<TracePanel scan={first} />);

  rerender(
    <TracePanel
      scan={scan({
        status: "RUNNING",
        stages: [
          stage("recon", "COMPLETED", {
            latency_ms: 250,
            model: "model-b",
            input_tokens: 900,
            output_tokens: 90,
            detail: "step two",
          }),
          stage("attack", "RUNNING", { latency_ms: 50 }),
        ],
      })}
    />,
  );

  expect(screen.getByText("step two")).toBeTruthy();
  expect(liveRegion().textContent).toBe("");
});

test("updates from polling and announces each change once while the scan runs", async () => {
  vi.useFakeTimers();
  try {
    const queued = scan({
      scan_id: "scan-live",
      status: "QUEUED",
      stages: [
        stage("recon", "PENDING"),
        stage("attack", "PENDING"),
        stage("remediation", "PENDING"),
        stage("verification", "PENDING"),
        stage("ledger", "PENDING"),
      ],
    });
    const running = scan({
      scan_id: "scan-live",
      status: "RUNNING",
      execution_mode: "LIVE_DOCKER_SANDBOX",
      stages: [
        stage("recon", "COMPLETED", { latency_ms: 80 }),
        stage("attack", "RUNNING"),
        stage("remediation", "PENDING"),
        stage("verification", "PENDING"),
        stage("ledger", "PENDING"),
      ],
    });
    const completed = scan({
      scan_id: "scan-live",
      status: "COMPLETED",
      execution_mode: "LIVE_DOCKER_SANDBOX",
      stages: [
        stage("recon", "COMPLETED", { latency_ms: 80 }),
        stage("attack", "COMPLETED", {
          latency_ms: 200,
          model: "test-model",
          input_tokens: 10,
          output_tokens: 2,
        }),
        stage("remediation", "SKIPPED", { detail: "no exploit was confirmed" }),
        stage("verification", "SKIPPED", { detail: "no exploit was confirmed" }),
        stage("ledger", "COMPLETED", { latency_ms: 3 }),
      ],
    });
    const replies = [queued, running, running, completed];
    let poll = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        const body = replies[Math.min(poll, replies.length - 1)];
        poll += 1;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }),
    );

    function LiveTrace() {
      const { scan: latest } = useScan("scan-live");
      return <TracePanel scan={latest} />;
    }

    render(<LiveTrace />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(within(rowFor("recon")).getByText("PENDING")).toBeTruthy();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(within(rowFor("recon")).getByText("COMPLETED")).toBeTruthy();
    expect(within(rowFor("attack")).getByText("RUNNING")).toBeTruthy();
    const runningAnnouncement =
      "Scan status: RUNNING. Stage recon: COMPLETED. Stage attack: RUNNING. " +
      "Execution mode: LIVE_DOCKER_SANDBOX.";
    expect(liveRegion().textContent).toBe(runningAnnouncement);

    // The next poll repeats the same scan: the announcement does not change.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(liveRegion().textContent).toBe(runningAnnouncement);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(within(rowFor("remediation")).getByText("SKIPPED")).toBeTruthy();
    expect(liveRegion().textContent).toBe(
      "Scan status: COMPLETED. Stage attack: COMPLETED. Stage remediation: SKIPPED. " +
        "Stage verification: SKIPPED. Stage ledger: COMPLETED.",
    );
  } finally {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  }
});

test("draws a bar only for stages with a latency, placed one after the other", () => {
  render(
    <TracePanel
      scan={scan({
        stages: [
          stage("recon", "COMPLETED", { latency_ms: 10 }),
          stage("attack", "COMPLETED", { latency_ms: 60 }),
          stage("remediation", "COMPLETED", { latency_ms: 30 }),
          stage("verification", "SKIPPED", { latency_ms: null }),
          stage("ledger", "COMPLETED", { latency_ms: null }),
        ],
      })}
    />,
  );

  const bar = (name: StageTrace["stage"]) => rowFor(name).querySelector('[data-bar="true"]');
  expect(bar("recon")).toBeTruthy();
  expect(bar("attack")).toBeTruthy();
  expect(bar("remediation")).toBeTruthy();
  expect(bar("verification")).toBeNull();
  expect(bar("ledger")).toBeNull();
  expect(Number(bar("attack")?.getAttribute("x"))).toBeGreaterThan(
    Number(bar("recon")?.getAttribute("x") ?? 0),
  );
  expect(Number(bar("remediation")?.getAttribute("x"))).toBeGreaterThan(
    Number(bar("attack")?.getAttribute("x") ?? 0),
  );
  expect(Number(bar("attack")?.getAttribute("width"))).toBeGreaterThan(
    Number(bar("recon")?.getAttribute("width") ?? 0),
  );
});

test("uses the execution mode label from GET /api/v1/health when provided", () => {
  render(
    <TracePanel
      scan={scan({ execution_mode: "LIVE_DOCKER_SANDBOX" })}
      modeLabel="Ran inside a local Docker container."
    />,
  );
  expect(screen.getByText("Ran inside a local Docker container.")).toBeTruthy();
});
