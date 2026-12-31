<div align="center">

# Raksa

**Exploit-verified security gate for Python FastAPI services — proves leaks with fresh canaries in isolated sandboxes, writes a patch, and re-verifies.**

<p>
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square" alt="License: Apache-2.0" />
  </a>
  <a href="https://github.com/maziazi-labs/raksa/actions/workflows/pipeline.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/maziazi-labs/raksa/pipeline.yml?branch=main&style=flat-square&label=CI" alt="CI Status" />
  </a>
  <a href="#architecture--tech-stack">
    <img src="https://img.shields.io/badge/Python-3.12%2B_%7C_FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="Python 3.12+ | FastAPI" />
  </a>
  <a href="#measured-results">
    <img src="https://img.shields.io/badge/Verified_Patches-149%2F160_(93.1%25)-10B981?style=flat-square" alt="Verified Patches: 149/160 (93.1%)" />
  </a>
  <a href="#measured-results">
    <img src="https://img.shields.io/badge/False_Positives-0%2F120_(0.0%25)-0EA5E9?style=flat-square" alt="False Positives: 0/120 (0.0%)" />
  </a>
  <a href="#quickstart">
    <img src="https://img.shields.io/badge/Offline_Tests-1%2C980-1F2937?style=flat-square" alt="1,980 Offline Tests" />
  </a>
  <a href="https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io">
    <img src="https://img.shields.io/badge/Live_Demo-Azure_(Jakarta)-0078D4?style=flat-square" alt="Live Demo on Azure Container Apps" />
  </a>
  <a href="https://youtu.be/pZek5FxAkQA">
    <img src="https://img.shields.io/badge/Demo_Video-YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white" alt="Watch Demo Video on YouTube" />
  </a>
</p>

<p>
  <a href="#live-demo">Live Demo</a> •
  <a href="#why-raksa">Why Raksa</a> •
  <a href="#how-it-works">How It Works</a> •
  <a href="#measured-results">Measured Results</a> •
  <a href="#architecture--tech-stack">Architecture</a> •
  <a href="#quickstart">Quickstart</a> •
  <a href="#limits-and-what-a-pass-does-not-mean">Limits</a> •
  <a href="#docs-and-community">Docs</a>
</p>

</div>

---

> **Summary:** Static scanners flood teams with false positives and miss business-logic flaws like cross-tenant IDOR, while LLM reviewers guess without proof. **Raksa** gives sub-second static feedback while you code (**Flow 1**), then boots your FastAPI service inside an egress-blocked sandbox with fresh secret canaries before you merge (**Flow 2**). A language model proposes attacks and patches; **deterministic code decides every verdict** from a captured canary, a health check, and a smoke comparison — never from model prose.

> **Honest Evidence Rule:** Every benchmark and cited figure on this page comes from recorded runs in [`docs/public/benchmark.md`](docs/public/benchmark.md) or primary sources in [`docs/public/sources.md`](docs/public/sources.md); the offline test count (`1,980`) is measured directly by `uv run pytest --collect-only -q`. The live benchmark measures **14 self-written FastAPI fixtures** — it does not claim a general real-world detection rate.

---

## Live Demo

<div align="center">

<a href="https://youtu.be/pZek5FxAkQA">
  <img src="https://img.youtube.com/vi/pZek5FxAkQA/maxresdefault.jpg" alt="Raksa: AI attacks your app, proves the leak, and tests the fix (YouTube Demo)" width="85%" />
</a>

<br />
<sub><b>Watch on YouTube:</b> <a href="https://www.youtube.com/watch?v=pZek5FxAkQA">Raksa: AI attacks your app, proves the leak, and tests the fix</a> · <b>Live Playground (Zero login · Zero API key · Incognito-ready):</b> <a href="https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io">https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io</a></sub>

</div>

<br />

<div align="center">

<a href="https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io/#/playground">
  <img src="docs/public/assets/dashboard.png" alt="Raksa Playground — Exploit proven, verified patch ready" width="92%" />
</a>

<br />
<sub><b>Live Playground screenshot:</b> <code>Invoice IDOR</code> exploited with fresh canaries (<code>200 Leaked</code>) and verified fixed in a second sandbox.</sub>

</div>

<details>
<summary><b>Inspect full Playground result</b> (post-patch <code>404 Blocked</code> proof, verified unified diff, trace timeline &amp; CLI card)</summary>
<br />
<div align="center">
  <img src="docs/public/assets/playground-full.png" alt="Raksa Playground full scan result with verified diff and trace" width="92%" />
</div>
</details>

### Three Proof Moments (What to Try in 30 Seconds)

1. **Exploit Proven + Patch Verified (`PATCHED_VERIFIED`).** Open [the Playground](https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io/#/playground), click **`Invoice IDOR`**, and press **Run security gate**. Inspect the live HTTP proof, the `PATCHED_VERIFIED` unified diff, and the Plain-English Impact Card.
2. **Zero False Positives on Safe Code (`PASS_NO_EXPLOIT_CONFIRMED`).** Click **`Admin route that may read every tenant`** (Benign) and confirm Raksa returns `PASS_NO_EXPLOIT_CONFIRMED` (`0%` false positives).
3. **Tamper-Evident Audit Report.** Click **Export Markdown / JSON** to inspect the redacted, hash-chained audit ledger entry (canary values are stripped before storage or export).

The hosted demo runs on Azure Container Apps in `indonesiacentral` (Jakarta) with an ephemeral ledger, separate daily scan budgets (`70` fixture + `30` custom live scans/day), and surge concurrency limits (`MAX_CONCURRENT_SCANS = 3`; see [self-hosting.md](docs/public/self-hosting.md) for limits and self-hosting instructions).

---

## Why Raksa?

| Capability | Static SAST (`Bandit` / `Semgrep`) | Comment-Only AI Reviewers | Raksa |
| :--- | :---: | :---: | :---: |
| Vulnerable fixtures flagged (14 self-written fixtures) | `4/8` (Bandit) · `1/8` (Semgrep) | Varies (unverified) | **`8/8`** |
| Benign fixtures flagged (false positives) | `1/6` (Bandit) · `0/6` (Semgrep) | Often noisy | **`0/6` (`0/120` live)** |
| Catches cross-tenant IDOR & logic flaws | Rarely (no runtime state) | Guesses from text | **Exploit-proven via fresh canaries** |
| Proves exploitability in an isolated sandbox | No | No | **Yes (no network egress)** |
| Writes & verifies fix in a second fresh sandbox | No | No | **Yes (new canaries + smoke check)** |
| Deterministic merge verdict (never model prose) | Rule-based | No (LLM opinion) | **Yes (`0` / `1` / `2` exit codes)** |
| Catches hallucinated PyPI packages (slopsquatting) | No | Rarely | **Yes (`raksa check` / `raksa mcp`)** |

### Why This Problem Matters

Primary sources and exact wording are logged in [`docs/public/sources.md`](docs/public/sources.md):

- **AI code introduces flaws at scale:** Veracode's *2025 GenAI Code Security Report* found AI-generated code introduced a risky security flaw in **45%** of generation tasks.
- **Package hallucination (slopsquatting):** Spracklen et al. (*USENIX Security 2025*) analyzed 576,000 code samples from 16 models and found at least **5.2%** of packages recommended by commercial models and **21.7%** by open-source models did not exist (205,474 unique hallucinated package names).
- **Real-world authorization leaks:** **CVE-2025-48757** (CVSS `9.3`, CRITICAL) documented insufficient row-level security in Lovable allowing unauthenticated reads/writes of arbitrary tables; the researcher's scan of 1,645 projects found 303 exposed endpoints across 170 projects (the vendor disputed the record).
- **Breach economics:** IBM's *Cost of a Data Breach Report 2026* puts the global average breach cost at **$4.99M** (**$11.5M** in the United States).

---

## How It Works

### Two Flows, One Gate

| | Flow 1: While You Code | Flow 2: Before You Merge |
| :--- | :--- | :--- |
| **Command** | `raksa check`, `raksa mcp` | `raksa gate` |
| **Uses an LLM** | No | Yes (proposes attacks & patches only) |
| **Runs your code** | No (read-only static analysis) | Yes, inside an egress-blocked sandbox |
| **Decides a merge** | No (fast editor/CLI feedback) | Yes, through deterministic exit codes |

- **Flow 1** reports candidate IDOR, SQL injection, command injection, and path traversal sinks, Bandit findings, and packages missing from PyPI. It reads only the workspace; its sole network call is the PyPI lookup (`0.230 s` cold p95 on 2,000 lines).
- **Flow 2** runs five stages:
  1. **Recon** — extracts routes, dangerous sinks, and missing imports deterministically (no LLM).
  2. **Attack** — asks an LLM for HTTP probes and executes them inside **Sandbox 1**. An exploit counts *only* when a response returns a fresh secret canary planted for that run.
  3. **Remediation** — asks an LLM for minimal search-and-replace edits.
  4. **Verification** — boots the patched app inside **Sandbox 2** with **rotated canaries**. The exploit must fail *and* baseline benign requests must keep passing.
  5. **Ledger** — appends a redacted, hash-chained record to SQLite and exports Markdown/JSON reports.

### Exit codes of `raksa gate`

| Exit Code | Verdict | Meaning |
| :---: | :--- | :--- |
| `0` | `PASS_NO_EXPLOIT_CONFIRMED` | Live sandbox ran, benign baseline passed, and no planted canary was captured. |
| `1` | `BLOCKED_EXPLOIT_CONFIRMED`, `PATCHED_VERIFIED`, `NEEDS_HUMAN_REVIEW` | Exploit confirmed — blocks merge until the verified patch is applied or reviewed. |
| `2` | `ERROR_DEGRADED` | Live checks did not complete (fail-closed). `--fail-open` returns `0` with an explicit warning that it is *not* a pass. |

---

## Measured Results

Every figure below is recorded in [`docs/public/benchmark.md`](docs/public/benchmark.md) or [`docs/public/sources.md`](docs/public/sources.md).

### Headline Scorecard

| Measure | Raksa | Bandit `1.9.4` | Semgrep `1.190.0` |
| :--- | ---: | ---: | ---: |
| Vulnerable fixtures flagged (14 self-written fixtures) | **8/8** | 4/8 | 1/8 |
| Benign fixtures flagged (false positives) | **0/6** | 1/6 | 0/6 |
| Live full-pipeline detection (160 vulnerable runs) | **156/160 (97.5%)** | — | — |
| Live full-pipeline false positives (120 benign runs) | **0/120 (0.0%)** | — | — |
| Live verified patches (160 vulnerable runs) | **149/160 (93.1%)** | — | — |
| Real unit economics (`gemini-2.5-flash`) | **`$0.00165–$0.00189`/scan** (`$0.001453` 2026-12-29 Daytona mean ≈ `$1.16` / 800 judging scans) | — | — |
| Automated offline test suite (`uv run pytest --collect-only -q`) | **`1,980` tests** | — | — |

### Flow 1 Speed (`raksa check --fast`)

Cold subprocess and warm in-process timings (20 runs per file size; reproduce with `uv run --no-sync python tests/unit/test_flow1_speed.py`):

| File Size (Lines) | Cold p50 (s) | Cold p95 (s) | Warm p50 (s) |
| ---: | ---: | ---: | ---: |
| 50 | 0.142 | 0.171 | 0.004 |
| 500 | 0.158 | 0.177 | 0.021 |
| 2,000 | 0.220 | 0.230 | 0.079 |

All cold p95 values sit well under the two-second interactive budget (slowest: `0.230 s`).

### Flow 2 Full Pipeline (280 Live Runs — Commit `c736424`)

14 self-written fixtures × 5 runs = 70 runs per suite (`gemini-2.5-flash`, 2026-12-31, total spend `$0.500855`):

| Measure | Docker `60s` | Daytona `60s` | Docker `120s` | Daytona `120s` |
| :--- | ---: | ---: | ---: | ---: |
| Detection rate (vulnerable fixtures) | 36/40 (90.0%) | **40/40 (100.0%)** | **40/40 (100.0%)** | **40/40 (100.0%)** |
| False positives (benign fixtures) | **0/30 (0.0%)** | **0/30 (0.0%)** | **0/30 (0.0%)** | **0/30 (0.0%)** |
| Verified patches (vulnerable fixtures) | **32/40 (80.0%)** | **39/40 (97.5%)** | **39/40 (97.5%)** | **39/40 (97.5%)** |
| Degraded runs | 4/70 | **0/70** | 1/70 | **0/70** |
| Latency p50, completed runs | 6.085 s | 16.200 s | 5.751 s | 15.558 s |
| Latency p95, completed runs | 11.263 s | 25.860 s | 13.321 s | 31.126 s |
| Cost per run (mean) | `$0.001652` | `$0.001854` | `$0.001756` | `$0.001893` |
| Cost total (70 runs) | `$0.115636` | `$0.129791` | `$0.122935` | `$0.132493` |

The model provider failed in 9 of the 280 runs (all on Docker; `0` sandbox errors and `0` timeouts across all 280 runs). `RAKSA_FALLBACK_MODEL` was unset in the local `.env`, so these runs do not test failover. Earlier baseline runs (`3065f36` and `00f63aa`) are recorded under [Before and after](docs/public/benchmark.md#before-and-after).

### Static Tools on the Same 14 Fixtures (Commit `00f63aa`, 2026-12-29)

| Tool | Version | Vulnerable Flagged | Benign Flagged | Proves Exploit | Verifies Fix |
| :--- | :--- | ---: | ---: | :---: | :---: |
| Bandit | `1.9.4` | 4/8 | 1/6 | No | No |
| Semgrep | `1.190.0` | 1/8 | 0/6 | No | No |
| **Raksa** | live gate | **8/8** | **0/6** | **Yes** | **Yes** |

Neither static tool proves an exploit or verifies a fix; Bandit and Semgrep also cover additional Python security classes beyond the four fixture classes.

> **Scope disclaimer:** These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code. Full per-fixture breakdowns, failures, and deviations are in [`docs/public/benchmark.md`](docs/public/benchmark.md).

---

## Architecture & Tech Stack

```mermaid
flowchart TB
  classDef det fill:#e8f0fe,stroke:#1a73e8,color:#0b2545
  classDef model fill:#fde7e9,stroke:#c5221f,color:#5f1a16
  classDef box fill:#e6f4ea,stroke:#137333,color:#0d3b22
  classDef out fill:#fef7e0,stroke:#b06000,color:#4a2a00

  R["Recon<br/>routes, sinks, imports"]:::det --> S["Sandbox 1<br/>no egress, fresh canaries"]:::box
  S --> A1["Attack plan<br/>MODEL CALL"]:::model --> A2["Guard + probes<br/>canary in response = exploit"]:::det
  A2 -->|"nothing captured"| P(["PASS_NO_EXPLOIT_CONFIRMED"]):::out
  A2 -->|"canary captured"| B["Patch proposal<br/>MODEL CALL"]:::model
  B --> V["Sandbox 2<br/>new canaries, verify exploit + smoke"]:::box
  V -->|"all checks pass"| PV(["PATCHED_VERIFIED"]):::out
  V -->|"fails, attempts left"| B
  V -->|"fails, no attempt left"| HR(["NEEDS_HUMAN_REVIEW"]):::out
  P --> L["Ledger<br/>redacted, hash-chained"]:::det
  PV --> L
  HR --> L
```

| Layer | Technology | Role |
| :--- | :--- | :--- |
| **Core Engine & CLI** | Python `3.12+`, Typer, Pydantic, Bandit, HTTPX, PyYAML, `pathspec` | Static recon, Flow 1 checks, PyPI slopsquatting check, deterministic oracles |
| **Sandboxed Verification** | Docker (`--network=none`, read-only rootfs) & Daytona SDK | Isolated target execution with per-run canary seeding & rotation |
| **Model Interface** | OpenAI SDK, Instructor (OpenRouter / OpenAI-compatible) | Structured attack and patch proposals (never sets verdicts) |
| **Audit Ledger & API** | FastAPI, Starlette, Uvicorn, `aiosqlite` (WAL) | Redacted hash-chained ledger, REST API, Markdown/JSON export |
| **IDE & CI Integrations** | FastMCP (`raksa mcp`), Reusable GitHub Action | In-editor checks (Claude Code, Cursor, VS Code) and PR gating |
| **Web Dashboard** | React, TypeScript, Tailwind CSS, Vite, Vitest | Playground, Home, Practice Guides, and Docs SPA served from one container |

Deep dives: [architecture.md](docs/public/architecture.md) · [verification.md](docs/public/verification.md) · [threat-model.md](docs/public/threat-model.md)

---

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and **Python 3.12+**. Node.js is only needed if you run the Vite dev server directly.

### 1. Run Flow 1 Without Cloning

```bash
uvx --from "git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa check .
```

> Note: do not run bare `uvx raksa` — `raksa` on PyPI is an unrelated package.

### 2. Clone & Run Locally

```bash
git clone https://github.com/maziazi-labs/raksa.git
cd raksa
uv sync --locked --all-extras
uv run raksa check fixtures/idor-invoice/app.py
```

The last command exits `1` because `fixtures/idor-invoice` is deliberately vulnerable: Flow 1 flags the cross-tenant lookup and prints the fix guidance.

- **Offline unit suite (no API key required):**
  ```bash
  uv run pytest
  ```
- **Live exploit-verified gate (requires Docker or `DAYTONA_API_KEY`, plus `RAKSA_LLM_API_KEY` & `RAKSA_LLM_MODEL`):**
  ```bash
  uv run raksa gate fixtures/idor-invoice
  ```

### 3. Run the Dashboard Locally

Set `RAKSA_LLM_API_KEY` and `RAKSA_LLM_MODEL` in `.env` (copy `.env.example` first), then either run the API and Vite dev server side by side:

```bash
uv run uvicorn api.main:app --reload --port 8080
npm --prefix web ci && npm --prefix web run dev
```

Or build and serve the API + built SPA from a single container:

```bash
docker build -t raksa . && docker run --rm -p 8080:8080 --env-file .env raksa
```

### 4. Editor (MCP) & CI (GitHub Actions)

- **Connect Claude Code, Cursor, or VS Code:** [`docs/public/mcp.md`](docs/public/mcp.md)
- **Gate pull requests in GitHub Actions:** [`docs/public/github-action.md`](docs/public/github-action.md)

---

## FastAPI First — Built to Expand

FastAPI is the verified first vertical wedge: the gate, its oracles, and its fixtures are proven end to end on FastAPI services before adding another stack, keeping the first vertical deep rather than thin. Stack #2 (`Flask` / `Express` / `Go`, chosen by community vote) and the contributor adapter contract are planned for `v1.2.0`.

---

## Limits and what a pass does not mean

Raksa targets self-contained FastAPI applications and four vulnerability classes: cross-tenant access (IDOR), SQL injection, command injection, and path traversal. Services that require an external database or identity provider receive static results only. Flow 1 checks the workspace statically; Flow 2 runs the target in a sandbox with no network egress, so behavior that depends on a real external service is not observed.

`PASS_NO_EXPLOIT_CONFIRMED` (exit `0`) means that this live run started a sandbox with fresh canary values, earned a stable benign baseline, sent the model's attacks and their variants for the classes it could seed, and captured no planted canary value. It does **not** mean:

- The application is secure, or that no vulnerability exists outside the probed surface, another vulnerability class, or a stateful or second-order path.
- A patch was produced or tested; on a pass, remediation and verification are skipped.
- The static findings or the dependency tree are clean; dependency checking is Flow 1 only.
- Every flagged sink was attacked; unresolved sinks are listed in the report with a `review_reason`.
- The run completed if exit `0` came from `--fail-open`; read the verdict, not only the exit code.
- The target's source stayed private: it is sent to the configured LLM endpoint by design (comments redacted, canary values never sent).
- The sandbox is a production boundary; it is a containment boundary for untrusted code with the limits recorded in [`threat-model.md`](docs/public/threat-model.md).

Verification is behavioral over HTTP and does not prove the absence of a bug. Known oracle gaps are listed in [`verification.md`](docs/public/verification.md).

---

## Disclosure

**AI assistance.** Raksa was built with AI coding assistance, and its Flow 2 gate calls a configurable OpenAI-compatible language model to propose attacks and patches. This README and the public documentation were drafted and revised with AI assistance. Every verdict is decided by deterministic code, not by the model.

**Third-party components.** Raksa builds on FastAPI, Starlette, Uvicorn, Pydantic, Typer, Bandit, HTTPX, PyYAML, `pathspec`, FastMCP, Instructor, the OpenAI SDK, `aiosqlite`, and the Daytona SDK; the dashboard uses React, Vite, Tailwind CSS, TypeScript, and Vitest. Sandboxes use Docker or Daytona, Flow 1 looks up package names on PyPI, the default LLM base URL is OpenRouter, and the public demo runs on Azure Container Apps. Exact versions are pinned in `uv.lock` and `web/package-lock.json`. Each component keeps its own license; Raksa itself is [Apache License 2.0](LICENSE) with attribution in [NOTICE](NOTICE). See [What leaves the machine](docs/public/self-hosting.md#what-leaves-the-machine) for the outbound connections of each setup.

---

## Docs and community

| Path | Content |
| :--- | :--- |
| [`docs/public/architecture.md`](docs/public/architecture.md) | Five stages, module map, and guardrails |
| [`docs/public/benchmark.md`](docs/public/benchmark.md) | Speed benchmark, live 280-run results, and regression guard |
| [`docs/public/sources.md`](docs/public/sources.md) | Primary sources for every published number |
| [`docs/public/verification.md`](docs/public/verification.md) | Canary oracles and known limits |
| [`docs/public/threat-model.md`](docs/public/threat-model.md) | Threats, controls, and what a pass does not mean |
| [`docs/public/self-hosting.md`](docs/public/self-hosting.md) | Self-hosting, public demo, and outbound connections |
| [`docs/public/mcp.md`](docs/public/mcp.md) | Connect Claude Code, Cursor, or VS Code |
| [`docs/public/github-action.md`](docs/public/github-action.md) | Use the gate in GitHub Actions |
| [`docs/CONTRIBUTING.md`](docs/CONTRIBUTING.md) | Workflow and checks |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Report a vulnerability |
| [`docs/AGENTS.md`](docs/AGENTS.md) | Rules for AI coding agents |
| [`LICENSE`](LICENSE) | Apache License 2.0 |
