// Reproducible axe + responsive screenshot check for the dark-only dashboard.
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
// It serves web/dist with a mock API built from the recorded answers in
// web/src/test/responses/, runs axe (WCAG 2.0/2.1/2.2 A/AA + best-practice)
// over empty, running, patched, needs-review, stored-result and 429 states at
// 360/390/768/1440 px, checks for horizontal overflow and CSP console errors,
// and writes axe-report.json plus dark-only PNGs.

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
const RESPONSES = path.resolve(new URL("../test/responses", import.meta.url).pathname);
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

function recorded(name) {
  return JSON.parse(fs.readFileSync(path.join(RESPONSES, `${name}.json`), "utf8")).response;
}

const PATCHED = recorded("patched");
const NEEDS_REVIEW = recorded("patch-rejected");
const STORED_RESULT = recorded("budget-used-up");
const VERSION = "1.0.0";
const FALLBACK_CHECK =
  `uvx --from "git+https://github.com/maziazi-labs/raksa.git@v${VERSION}" raksa check .`;

const FIXTURES = [
  {
    id: "idor-invoice",
    title: "Invoice IDOR",
    summary: "Tenant A reads tenant B's invoice, including the canary in the note.",
    vuln_class: "idor",
    source: 'from fastapi import FastAPI\n\napp = FastAPI()\n@app.get("/invoices/{id}")\ndef read(id: int):\n    return {}\n',
  },
];

const RUNNING = {
  ...PATCHED,
  status: "RUNNING",
  verdict: null,
  stages: PATCHED.stages.slice(0, 2).map((stage, index) => ({
    ...stage,
    status: index === 0 ? "COMPLETED" : "RUNNING",
  })),
};

const SCENARIOS = [
  { name: "empty", wait: "How a scan works" },
  { name: "running", wait: "Running the gate on Invoice IDOR" },
  { name: "patched", wait: "Exploit proven, verified patch ready" },
  { name: "needs-review", wait: "Exploit confirmed, patch incomplete" },
  { name: "stored-result", wait: "Stored result" },
  { name: "429", wait: "Rate limited" },
];

const WIDTHS = [360, 390, 768, 1440];
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
let scenario = "empty";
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
    if (url.pathname === "/api/v1/health") {
      return send(200, {
        status: "ok",
        version: VERSION,
        execution_modes: { LIVE_DOCKER_SANDBOX: "Ran in a local Docker container." },
      });
    }
    if (url.pathname === "/api/v1/fixtures") return send(200, FIXTURES);
    if (url.pathname === "/api/v1/scans" && req.method === "POST") {
      if (scenario === "stored-result") return send(200, STORED_RESULT);
      if (scenario === "429") {
        return send(
          429,
          {
            detail: "the daily scan budget is used up; try again later",
            fallback: { check: FALLBACK_CHECK },
          },
          { "Retry-After": "5" },
        );
      }
      return send(202, { scan_id: PATCHED.scan_id, status: "QUEUED", stages: [] });
    }
    if (url.pathname.startsWith("/api/v1/scans/")) {
      if (scenario === "running") return send(200, RUNNING);
      if (scenario === "needs-review") return send(200, NEEDS_REVIEW);
      return send(200, PATCHED);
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
  for (const { name, wait } of SCENARIOS) {
    for (const width of WIDTHS) {
      await fetch(`${base}/__state`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario: name }),
      });
      const context = await browser.newContext({
        viewport: { width, height: 900 },
        colorScheme: "dark",
        reducedMotion: "reduce",
      });
      const page = await context.newPage();
      const cspErrors = [];
      page.on("console", (message) => {
        if (message.type() === "error" && /content security policy|csp/i.test(message.text())) {
          cspErrors.push(message.text());
        }
      });
      await page.goto(`${base}/#/playground`, { waitUntil: "networkidle" });
      if (name !== "empty") {
        await page.getByRole("button", { name: /Invoice IDOR/ }).click();
        await page.getByRole("button", { name: "Run security gate" }).click();
        await page.getByText(wait).first().waitFor({ timeout: 10000 });
      } else {
        await page.getByText(wait).first().waitFor({ timeout: 10000 });
      }
      await page.evaluate(() => document.fonts.ready);
      await page.waitForTimeout(400);
      await page.addScriptTag({ path: AXE });
      const result = await page.evaluate(() =>
        window.axe.run(document, {
          runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] },
        }),
      );
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      report.push({
        scenario: name,
        width,
        violations: result.violations.map((v) => ({ impact: v.impact, id: v.id, nodes: v.nodes.length })),
        horizontalOverflowPx: overflow,
        cspErrors,
      });
      await page.screenshot({ path: path.join(OUT, `${name}-${width}.png`), fullPage: true });
      await context.close();
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, "axe-report.json"), JSON.stringify(report, null, 2) + "\n");
  const failed = report.filter(
    (r) => r.violations.length > 0 || r.horizontalOverflowPx > 0 || r.cspErrors.length > 0,
  );
  console.log(`${report.length} checks, ${failed.length} with violations, overflow or CSP errors`);
  if (failed.length > 0) {
    console.log(JSON.stringify(failed, null, 2));
    process.exitCode = 1;
  }
} finally {
  server?.close();
}
