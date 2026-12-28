// Reproducible axe + responsive screenshot check for dashboard PRs.
//
// Run after `npm --prefix web run build`. No dependency is added to
// web/package.json: pass the paths to an installed `axe-core` (axe.min.js) and
// `playwright-core`, plus a Chromium executable. Example:
//
//   node web/src/screenshots/axe-audit.mjs \
//     --axe /path/to/axe-core/axe.min.js \
//     --playwright /path/to/playwright-core/index.mjs \
//     --chrome /path/to/chrome
//
// It serves web/dist with a mock API, runs axe (WCAG 2.0/2.1/2.2 A/AA +
// best-practice) over empty, completed, degraded, rate-limited, expired,
// error and loading states at 360/768/1440 px in light and dark schemes,
// checks for horizontal overflow, and writes axe-report.json plus PNGs.

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((entries, arg, index, all) => {
    if (arg.startsWith("--")) entries.push([arg.slice(2), all[index + 1]]);
    return entries;
  }, []),
);

const OUT = path.resolve(args.out ?? path.dirname(new URL(import.meta.url).pathname));
const DIST = path.resolve(new URL("../../dist", import.meta.url).pathname);
const CHROME = args.chrome ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

function requireArg(name) {
  if (!args[name]) {
    console.error(`Missing --${name}`);
    process.exit(2);
  }
  return args[name];
}

const { chromium } = await import(pathToFileURL(path.resolve(requireArg("playwright"))).href);
const AXE = path.resolve(requireArg("axe"));

const FIXTURES = [
  {
    id: "idor-invoice",
    title: "Invoice IDOR",
    summary: "Tenant A reads tenant B's invoice, including the canary in the note.",
    vuln_class: "idor",
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n@app.get("/invoices/{id}")\ndef read(id: int):\n    return {}\n',
  },
];

const COMPLETED = {
  scan_id: "scan-1",
  status: "COMPLETED",
  execution_mode: "LIVE_DOCKER_SANDBOX",
  verdict: "PATCHED_VERIFIED",
  oracle_result: {
    boot_ok: true,
    health_status: 200,
    exploit_blocked: true,
    canary_leaked: false,
    smoke_tests_passed: true,
    promoted_smoke_count: 2,
  },
  stages: [
    { stage: "recon", status: "COMPLETED", latency_ms: 120, model: "claude-sonnet", input_tokens: 410, output_tokens: 90 },
    { stage: "attack", status: "COMPLETED", latency_ms: 480, model: "claude-sonnet", input_tokens: 820, output_tokens: 140 },
    { stage: "remediation", status: "COMPLETED", latency_ms: 310, model: "claude-sonnet", input_tokens: 730, output_tokens: 180 },
    { stage: "verification", status: "COMPLETED", latency_ms: 260, model: "claude-sonnet", input_tokens: 610, output_tokens: 110 },
    { stage: "ledger", status: "COMPLETED", latency_ms: 12 },
  ],
  impact_card: {
    risk_plain_english: "One tenant can read another tenant's invoice because the invoice id is not checked against the caller.",
    sandbox_proof_summary: "The sandbox read the note belonging to a different tenant.",
    why_fix_is_safe: "Checking ownership before returning the row leaves the ordinary invoice view unchanged.",
  },
  transcripts: [
    { phase: "exploit", request: { method: "GET", path: "/invoices/2" }, status: 200, headers: { "content-type": "application/json" }, body: '{"note":"<img onerror=alert(1)>"}' },
    { phase: "verify", request: { method: "GET", path: "/invoices/2" }, status: 403, headers: { "content-type": "application/json" }, body: '{"detail":"forbidden"}' },
  ],
  unresolved_sinks: [{ file: "app.py", line: 6, call: "db.execute(query)", vuln_class: "idor" }],
  unified_diff: "--- a/app.py\n+++ b/app.py\n@@ -4,5 +4,7 @@\n @app.get(\"/invoices/{id}\")\n-def read(id: int):\n-    return db.execute(f\"SELECT * FROM invoices WHERE id = {id}\")\n+def read(id: int, user=Depends(current_user)):\n+    return db.execute(\"SELECT * FROM invoices WHERE id = ? AND owner = ?\", (id, user.id))\n",
};

const DEGRADED = {
  ...COMPLETED,
  execution_mode: "DEGRADED_STATIC_ONLY",
  degraded_reason: "SANDBOX_UNAVAILABLE",
  verdict: "ERROR_DEGRADED",
  stages: [{ stage: "recon", status: "COMPLETED" }, { stage: "attack", status: "FAILED", detail: "No sandbox was available." }],
  impact_card: null,
  transcripts: [],
  unresolved_sinks: [],
  unified_diff: null,
};

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
let scenario = "completed";
let server;

try {
  server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const send = (status, body, headers = {}) => {
      res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/__state" && req.method === "POST") {
      let data = "";
      req.on("data", (chunk) => (data += chunk));
      req.on("end", () => {
        scenario = JSON.parse(data).scenario;
        send(200, { scenario });
      });
      return;
    }
    if (url.pathname === "/api/v1/fixtures") return send(200, FIXTURES);
    if (url.pathname === "/api/v1/scans" && req.method === "POST") return send(202, { scan_id: "scan-1", status: "QUEUED", stages: [] });
    if (url.pathname.startsWith("/api/v1/scans/")) {
      if (scenario === "loading") return;
      if (scenario === "rate-limited") return send(429, { detail: "slow down" }, { "Retry-After": "5" });
      if (scenario === "expired") return send(404, { detail: "unknown scan" });
      if (scenario === "error") return send(503, { detail: "service unavailable" });
      if (scenario === "degraded") return send(200, DEGRADED);
      return send(200, COMPLETED);
    }
    const file = path.join(DIST, url.pathname === "/" ? "/index.html" : url.pathname);
    if (!file.startsWith(DIST) || !fs.existsSync(file)) return send(404, { detail: "not found" });
    res.writeHead(200, { "Content-Type": MIME[path.extname(file)] ?? "application/octet-stream" });
    fs.createReadStream(file).pipe(res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  const browser = await chromium.launch({ executablePath: CHROME, headless: true, args: ["--no-sandbox"] });
  const report = [];
  for (const name of ["empty", "completed", "degraded", "rate-limited", "expired", "error", "loading"]) {
    for (const scheme of ["light", "dark"]) {
      for (const width of [360, 768, 1440]) {
        await fetch(`${base}/__state`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scenario: name }),
        });
        const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: scheme });
        const page = await context.newPage();
        await page.goto(base, { waitUntil: "networkidle" });
        if (name !== "empty") {
          await page.getByRole("button", { name: /Invoice IDOR/ }).click();
          await page.getByRole("button", { name: "Run security gate" }).click();
          await page.waitForTimeout(1300);
        }
        const isDark = await page.evaluate(() => document.documentElement.classList.contains("dark"));
        if (isDark !== (scheme === "dark")) await page.getByRole("button", { name: "Dark mode" }).click();
        await page.addScriptTag({ path: AXE });
        const result = await page.evaluate(() =>
          window.axe.run(document, {
            runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] },
          }),
        );
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        report.push({
          scenario: name,
          scheme,
          width,
          violations: result.violations.map((v) => ({ impact: v.impact, id: v.id, nodes: v.nodes.length })),
          horizontalOverflowPx: overflow,
        });
        if (name === "completed" || name === "empty") {
          await page.screenshot({ path: path.join(OUT, `${name}-${width}-${scheme}.png`), fullPage: true });
        }
        await context.close();
      }
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, "axe-report.json"), JSON.stringify(report, null, 2) + "\n");
  const failed = report.filter((r) => r.violations.length > 0 || r.horizontalOverflowPx > 0);
  console.log(`${report.length} checks, ${failed.length} with violations or overflow`);
  if (failed.length > 0) {
    console.log(JSON.stringify(failed, null, 2));
    process.exitCode = 1;
  }
} finally {
  server?.close();
}
