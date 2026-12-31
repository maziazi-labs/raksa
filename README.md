# Raksa

**30-Second Judge Quick Start** — live demo on Azure Container Apps in Jakarta,
zero login, zero API key, Incognito-ready:
<https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io>

1. Open <https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io/#/playground>,
   click **`Invoice IDOR`** → press **Run security gate** → inspect the
   `PATCHED_VERIFIED` unified diff and the Plain-English Impact Card.
2. Click **`Admin route that may read every tenant`** (Benign) → confirm
   `PASS_NO_EXPLOIT_CONFIRMED` (`0%` false positives).
3. Click **Export Markdown / JSON** to inspect the redacted, hash-chained audit
   report.

## What We Measured

| Measure | Raksa | Bandit `1.9.4` | Semgrep `1.190.0` |
| --- | ---: | ---: | ---: |
| Vulnerable fixtures flagged (14 self-written fixtures) | 8/8 | 4/8 | 1/8 |
| Benign fixtures flagged (false positives) | 0/6 | 1/6 | 0/6 |
| Live full-pipeline detection (160 vulnerable runs) | 156/160 (97.5%) | — | — |
| Live full-pipeline false positives (120 benign runs) | 0/120 (0.0%) | — | — |
| Live verified patches (160 vulnerable runs) | 149/160 (93.1%) | — | — |
| Real unit economics (`gemini-2.5-flash`, 2026-12-29 run) | `~$0.00145/scan` (`$0.001453` Daytona mean) ≈ `$1.16` for 800 judging scans | — | — |
| Test suite | `1,845+` unit tests | — | — |

The live rows add up four suites of 70 runs: Docker and Daytona, each with a
`60s` and a `120s` timeout. Benchmark numbers follow
[benchmark.md](docs/public/benchmark.md) and
[sources.md](docs/public/sources.md); the 800-scan projection is in
[self-hosting.md](docs/public/self-hosting.md). Full tables, method and limits
are under [Measured results](#measured-results).

## FastAPI First — Built to Expand

FastAPI is the verified first vertical wedge: the gate, its oracles and its
fixtures are proven end to end on FastAPI services before any other stack, so
the first vertical is deep rather than wide. Stack #2 (`Flask`/`Express`/`Go`)
is planned for `v1.2.0`.

Security gate for Python FastAPI services. Raksa gives fast, read-only feedback
while you code, then tries to exploit your service in an isolated sandbox before
you merge. If an exploit works, it proposes a patch and verifies it in a fresh
sandbox with new secret values.

A language model proposes attacks and patches. Deterministic code decides every
verdict from a secret value captured in a response, a health check and a smoke
comparison. No verdict comes from model text.

![Raksa dashboard](docs/public/assets/dashboard.png)

## What it does

| | Flow 1: while you code | Flow 2: before you merge |
| --- | --- | --- |
| Command | `raksa check`, `raksa mcp` | `raksa gate` |
| Uses an LLM | No | Yes |
| Runs your code | No | Yes, in a sandbox with no network egress |
| Decides a merge | No, feedback only | Yes, through its exit code |

Flow 1 reports possible IDOR, SQL injection, command injection and path
traversal sinks, Bandit findings, and packages that do not exist on PyPI.
It reads only the workspace; its only network call is the PyPI package lookup.

Flow 2 has five stages:

1. **Recon** finds routes, dangerous calls and missing imports without an LLM.
2. **Attack** asks an LLM for HTTP requests and runs them inside sandbox 1. An
   exploit counts only when a response contains a secret planted for that run.
3. **Remediation** asks an LLM for search-and-replace edits.
4. **Verification** boots the patched code in sandbox 2 with new secret values.
   The exploit must fail, and the requests that worked before must still work.
5. **Ledger** appends a redacted, hash-chained record and exports a report.

### Exit codes of `raksa gate`

| Code | Verdict |
| --- | --- |
| `0` | `PASS_NO_EXPLOIT_CONFIRMED` |
| `1` | `BLOCKED_EXPLOIT_CONFIRMED`, `PATCHED_VERIFIED` (until you apply the patch), `NEEDS_HUMAN_REVIEW` |
| `2` | `ERROR_DEGRADED`: the live checks did not run. `--fail-open` turns this into `0`, with a warning that it is not a pass. |

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12 or later. Node.js is
needed only for the dashboard.

```bash
git clone https://github.com/maziazi-labs/raksa.git
cd raksa
uv sync --locked --all-extras
uv run raksa check fixtures/idor-invoice/app.py
```

The last command exits `1` because that fixture is deliberately vulnerable: the
static check prints a possible cross-tenant lookup and the fix to apply. Run
`uv run pytest` for the offline unit suite, or `uv run raksa gate
fixtures/idor-invoice` with `RAKSA_LLM_API_KEY` and `RAKSA_LLM_MODEL` set to run
the exploit-verified gate (it needs Docker or a Daytona key).

To use the dashboard locally, set `RAKSA_LLM_API_KEY` and `RAKSA_LLM_MODEL` in
`.env` (copy `.env.example` first), then start the API and the Vite dev server
in two terminals:

```bash
uv run uvicorn api.main:app --reload --port 8080
npm --prefix web ci && npm --prefix web run dev
```

Or serve the API and built dashboard from one container:

```bash
docker build -t raksa . && docker run --rm -p 8080:8080 --env-file .env raksa
```

## Live demo

The public demo runs on Azure Container Apps in `indonesiacentral` (Jakarta):
<https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io>.
It has no login and an ephemeral ledger. Run the dashboard locally with the
commands above, or see [self-hosting.md](docs/public/self-hosting.md) for the
demo environment and its limits.

## Architecture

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

The full diagram, module map, canary rules and guardrails are on the
[architecture page](docs/public/architecture.md). The reasoning behind the
oracles and the bypasses they catch is in
[verification.md](docs/public/verification.md); the threat model is in
[threat-model.md](docs/public/threat-model.md).

## Measured results

Every number below comes from [benchmark.md](docs/public/benchmark.md) or
[sources.md](docs/public/sources.md), where the measurement method and the
primary sources are recorded.

**Flow 1 speed** (`raksa check --fast`, cold process, 20 runs per size):

| Lines | Cold p50 (s) | Cold p95 (s) | Warm p50 (s) |
| ---: | ---: | ---: | ---: |
| 50 | 0.142 | 0.171 | 0.004 |
| 500 | 0.158 | 0.177 | 0.021 |
| 2000 | 0.220 | 0.230 | 0.079 |

All cold p95 values are under the two-second budget, with the slowest at
0.230 s. Reproduce with `uv run --no-sync python tests/unit/test_flow1_speed.py`.

**Flow 2 full pipeline** (280 live runs: 14 self-written fixtures, 5 runs each
per suite, `gemini-2.5-flash`, 2026-12-31, commit `c736424`):

| Measure | Docker `60s` | Daytona `60s` | Docker `120s` | Daytona `120s` |
| --- | ---: | ---: | ---: | ---: |
| Detection rate (vulnerable fixtures) | 36/40 (90.0%) | 40/40 (100.0%) | 40/40 (100.0%) | 40/40 (100.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 32/40 (80.0%) | 39/40 (97.5%) | 39/40 (97.5%) | 39/40 (97.5%) |
| Degraded runs | 4/70 | 0/70 | 1/70 | 0/70 |
| Latency p50, completed runs | 6.085 s | 16.200 s | 5.751 s | 15.558 s |
| Latency p95, completed runs | 11.263 s | 25.860 s | 13.321 s | 31.126 s |
| Cost per run (mean) | $0.001652 | $0.001854 | $0.001756 | $0.001893 |
| Cost total (70 runs) | $0.115636 | $0.129791 | $0.122935 | $0.132493 |

The model provider failed in 9 of the 280 runs, all on Docker. No fallback model
was configured, so these runs do not test failover. The earlier results are in
[Before and after](docs/public/benchmark.md#before-and-after).

**Static tools on the same 14 fixtures** (commit `00f63aa`, 2026-12-29):

| Tool | Version | Vulnerable fixtures flagged | Benign fixtures flagged | Proves the exploit | Verifies a fix |
| --- | --- | ---: | ---: | --- | --- |
| Bandit | `1.9.4` | 4/8 | 1/6 | no | no |
| Semgrep | `1.190.0` | 1/8 | 0/6 | no | no |
| Raksa | live gate | 8/8 | 0/6 | yes | yes |

Neither static tool proves an exploit or verifies a fix: both emit findings
only, with no canary and no patched-sandbox run. Bandit and Semgrep also cover
classes the 14 fixtures do not represent.

> These are 14 self-written fixtures. Fourteen self-written fixtures do not
> support a general detection rate: the table measures Raksa on these fixtures
> only, not on real-world code.

Full per-fixture results, failures and deviations are in
[benchmark.md](docs/public/benchmark.md).

**Why this problem matters** (primary sources and exact wording in
[sources.md](docs/public/sources.md)):

- Veracode's 2025 GenAI Code Security Report: AI-generated code introduced a
  risky security flaw in 45% of tests (generation tasks).
- Spracklen et al., USENIX Security 2025: in 576,000 code samples from 16
  models, at least 5.2% of packages recommended by commercial models and 21.7%
  by open-source models did not exist, with 205,474 unique hallucinated package
  names.
- CVE-2025-48757 (CVSS 9.3, CRITICAL): insufficient row-level security in
  Lovable let unauthenticated attackers read or write arbitrary tables of
  generated sites; the vendor disputed the record. The researcher's scan of
  1,645 projects found 303 exposed endpoints across 170 projects.
- IBM, Cost of a Data Breach Report 2026: global average $4.99M, United States
  average $11.5M.

## Limits and what a pass does not mean

Raksa targets self-contained FastAPI applications and four vulnerability
classes: cross-tenant access (IDOR), SQL injection, command injection and path
traversal. Services that need an external database or identity provider get
static results only. Flow 1 checks the workspace statically; Flow 2 runs the
target in a sandbox with no network egress, so behavior that needs a real
external service is not observed.

`PASS_NO_EXPLOIT_CONFIRMED` (exit `0`) means that this live run started a
sandbox with fresh canary values, earned a stable benign baseline, sent the
model's attacks and their variants for the classes it could seed, and captured
no planted canary value. It does **not** mean:

- The application is secure, or that no vulnerability exists outside the
  probed surface, another vulnerability class, or a stateful or second-order
  path.
- A patch was produced or tested; on a pass, remediation and verification are
  skipped.
- The static findings or the dependency tree are clean; dependency checking is
  Flow 1 only.
- Every flagged sink was attacked; unresolved sinks are listed in the report
  with a `review_reason`.
- The run completed if exit `0` came from `--fail-open`; read the verdict, not
  only the exit code.
- The target's source stayed private: it is sent to the configured LLM
  endpoint by design (comments redacted, canary values never sent).
- The sandbox is a production boundary; it is a containment boundary for
  untrusted code with the limits recorded in
  [threat-model.md](docs/public/threat-model.md).

Verification is behavioral over HTTP and does not prove the absence of a bug.
Known oracle gaps are listed in
[verification.md](docs/public/verification.md).

## Disclosure

**AI assistance.** Raksa was built with AI coding assistance, and its Flow 2
gate calls a configurable OpenAI-compatible language model to propose attacks
and patches. This README and the public documentation were drafted and revised
with AI assistance. Every verdict is decided by deterministic code, not by the
model.

**Third-party components.** Raksa builds on FastAPI, Starlette, Uvicorn,
Pydantic, Typer, Bandit, HTTPX, PyYAML, pathspec, FastMCP, Instructor, the
OpenAI SDK, aiosqlite and the Daytona SDK; the dashboard uses React, Vite,
Tailwind CSS, TypeScript and Vitest. Sandboxes use Docker or Daytona, Flow 1
looks up package names on PyPI, the default LLM base URL is OpenRouter, and the
public demo runs on Azure Container Apps. Exact versions are pinned in
`uv.lock` and `web/package-lock.json`. Each component keeps its own license;
Raksa itself is [Apache License 2.0](LICENSE) with attribution in
[NOTICE](NOTICE). See
[What leaves the machine](docs/public/self-hosting.md#what-leaves-the-machine)
for the outbound connections of each setup.

## Docs and community

| Path | Content |
| --- | --- |
| [docs/public/architecture.md](docs/public/architecture.md) | Five stages, module map and guardrails |
| [docs/public/benchmark.md](docs/public/benchmark.md) | Speed benchmark, live full-pipeline results and regression guard |
| [docs/public/sources.md](docs/public/sources.md) | Primary sources for every published number |
| [docs/public/verification.md](docs/public/verification.md) | Canary oracles and known limits |
| [docs/public/threat-model.md](docs/public/threat-model.md) | Threats, controls and what a pass does not mean |
| [docs/public/self-hosting.md](docs/public/self-hosting.md) | Self-hosting, public demo and outbound connections |
| [docs/public/mcp.md](docs/public/mcp.md) | Connect Claude Code, Cursor or VS Code |
| [docs/public/github-action.md](docs/public/github-action.md) | Use the gate in GitHub Actions |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | Workflow and checks |
| [docs/SECURITY.md](docs/SECURITY.md) | Report a vulnerability |
| [docs/AGENTS.md](docs/AGENTS.md) | Rules for AI coding agents |
| [LICENSE](LICENSE) | Apache License 2.0 |
