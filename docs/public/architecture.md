# Architecture

One page for how the agents, the tools, the state and the guardrails fit
together. Every claim below names the module that implements it.

The rule the whole page follows: **a language model proposes, deterministic code
decides.** No verdict comes from model text. A verdict comes from a canary value
captured in a response, from a health check and from a smoke comparison; the
ledger only records it. Enforced in `raksa_core/orchestrator.py` and
`raksa_core/schemas.py`.

Two flows share the code base:

- **Flow 1, while you code** — `raksa check` and `raksa mcp`: static only, no
  model, no execution, no read outside the workspace. `raksa_core/ast_recon.py`,
  `raksa_core/hints.py`, `raksa_mcp/server.py`.
- **Flow 2, before you merge** — `raksa gate`: the five stages on this page,
  driven by `run_gate()` in `raksa_core/orchestrator.py`.

The detailed arguments behind the canary and oracle decisions are in
[verification.md](verification.md). What Raksa protects and from whom is in
[threat-model.md](threat-model.md).

## The five stages

Blue boxes are deterministic code. Red boxes are the only model calls. Green
boxes are the lifetime of a sandbox. Yellow boxes are the verdicts.

```mermaid
flowchart TB
  classDef det fill:#e8f0fe,stroke:#1a73e8,color:#0b2545
  classDef model fill:#fde7e9,stroke:#c5221f,color:#5f1a16
  classDef box fill:#e6f4ea,stroke:#137333,color:#0d3b22
  classDef out fill:#fef7e0,stroke:#b06000,color:#4a2a00

  subgraph ST1["Stage 1 · recon — deterministic"]
    R1["scan_bundle()<br/>routes, sinks, missing imports"]:::det
    R2["plan_seeding()<br/>is there a secret to plant?"]:::det
    R1 --> R2
  end

  SB1["sandbox 1 starts<br/>Docker or Daytona · no egress · fresh canaries"]:::box

  subgraph ST2["Stage 2 · attack — one model call"]
    A1["generate_attack_plan()<br/>MODEL CALL → AttackPlan"]:::model
    A2["validate_attack_plan()<br/>guard drops unsafe requests"]:::det
    A3["promote_smoke_requests()<br/>benign baseline, probed twice"]:::det
    A4["probe the attacks and their variants<br/>inside sandbox 1"]:::det
    A5["captured_canaries()<br/>proof = a planted value in a response"]:::det
    A1 --> A2 --> A3 --> A4 --> A5
  end

  subgraph ST3["Stage 3 · remediation — one model call per attempt, at most 2"]
    B1["propose_patch()<br/>MODEL CALL → PatchProposal"]:::model
    B2["apply_edits() + lint_patch()<br/>refuses a patch that hides the proof"]:::det
    B1 --> B2
  end

  subgraph ST4["Stage 4 · verification — deterministic"]
    C0["sandbox 1 closed"]:::box
    C1["sandbox 2 starts<br/>patched bundle · new canary values"]:::box
    C2["verify_patch()<br/>health, exploits, smoke, owner read"]:::det
    C3["sandbox 2 closes"]:::box
    C4["patch_is_verified()"]:::det
    C0 --> C1 --> C2 --> C3 --> C4
  end

  subgraph ST5["Stage 5 · ledger — deterministic, always last"]
    L1["LedgerStore.append(ScanResponse)<br/>redacted, hash-chained"]:::det
  end

  DEG(["ERROR_DEGRADED<br/>UNSEEDABLE_DYNAMIC_CHECK"]):::out
  PASS(["PASS_NO_EXPLOIT_CONFIRMED<br/>capped by the baseline"]):::out
  VER(["PATCHED_VERIFIED"]):::out
  REVIEW(["NEEDS_HUMAN_REVIEW"]):::out

  R2 -->|"no usable secret"| DEG
  R2 -->|"testable classes"| SB1
  SB1 --> ST2
  A5 -->|"nothing captured"| PASS
  A5 -->|"canary captured"| ST3
  ST3 --> ST4
  C4 -->|"all checks pass"| VER
  C4 -->|"fails, an attempt is left"| ST3
  C4 -->|"fails, no attempt left"| REVIEW
  VER --> ST5
  REVIEW --> ST5
  PASS --> ST5
  DEG --> ST5
```

Two paths leave the diagram early and are not drawn, so it stays readable:

- `patch=False` (`raksa gate --no-patch`) stops after a confirmed exploit and
  returns `BLOCKED_EXPLOIT_CONFIRMED`. `raksa_core/orchestrator.py`.
- On any path that does not reach stage 4, sandbox 1 is closed in the `finally`
  of `run()` before the ledger is written. `raksa_core/orchestrator.py`.

| Stage | Model call | Sandbox | What it leaves behind |
| --- | --- | --- | --- |
| recon | No | None | `StaticScanResult`: routes, sinks, bandit findings, missing imports |
| attack | One, for the attack plan | Sandbox 1 starts and stays open | The confirmed exploits, the promoted baseline, the transcripts |
| remediation | One per patch attempt | Sandbox 1 still open | A `PatchResult` with a diff, or the reason the attempt was refused |
| verification | No | Sandbox 1 closes, sandbox 2 starts and closes per attempt | `DualOracleResult` |
| ledger | No | None | One hash-chained row, and the `run_digest` on the response |

### Stage 1 — recon

Deterministic, no model, and no target code is executed. `scan_bundle()` in
`raksa_core/ast_recon.py` parses each Python file once and runs the route
extractor (`raksa_core/recon/routes.py`), the auth dependency extractor
(`raksa_core/recon/auth.py`), the four sink finders
(`raksa_core/recon/sinks/sqli.py`, `raksa_core/recon/sinks/cmdi.py`,
`raksa_core/recon/sinks/path_traversal.py`, `raksa_core/recon/sinks/idor.py`),
Bandit (`raksa_core/recon/bandit.py`) and the import allowlist
(`raksa_core/recon/imports.py`). Findings on changed lines come first
(`raksa_core/gitdiff.py` sets those lines from `--git-diff`).

Between recon and attack, `plan_seeding()` in `raksa_core/seeding.py` decides
which flagged classes can be seeded with a secret, and therefore which classes
may run at all. It is static too: it reads the source, never imports it. A
target that cannot be seeded ends the run as `ERROR_DEGRADED` with
`UNSEEDABLE_DYNAMIC_CHECK`; a class that cannot be seeded while another can
stays in `unresolved_sinks` and is never counted as a pass.

### Stage 2 — attack

The attack stage starts sandbox 1 and keeps it open. `_start_sandbox()` in
`raksa_core/orchestrator.py` tries the runners that `select_runner()` in
`raksa_core/sandbox/selection.py` ranked (Daytona when its key is set, then
Docker when the daemon answers and this is not the public demo) and moves to the
next one only when a runner raises `SandboxUnavailableError` before its target
starts. Sandbox boot time is inside the attack stage, so the stage trace shows
it.

Inside the stage: one model call builds the plan
(`raksa_core/agents/attacker.py`), the guard trims it
(`raksa_core/attack_guard.py`), the benign baseline is promoted
(`raksa_core/baseline.py`), the attacks and their variants are probed
(`raksa_core/orchestrator.py`, `raksa_core/variants.py`) and the responses are
judged by `captured_canaries()` in `raksa_core/oracles.py`. A response counts
only if it carries a canary value planted in this sandbox, in plain text or in
a URL, HTML, JSON or base64 encoding.

### Stage 3 — remediation

One model call per attempt (`raksa_core/agents/remediator.py`) produces a
`PatchProposal` of search-and-replace edits and an `ImpactCard`. The edits are
applied to the original source by `apply_edits()` in `raksa_core/patching.py`,
which refuses an edit that does not match exactly one place or that breaks the
syntax. `lint_patch()` in `raksa_core/patch_lint.py` then refuses a patch that
hides the canary instead of fixing the bug, before a second sandbox starts. A
refused attempt is not a verdict: its reason is handed to the next attempt.

### Stage 4 — verification

`verify_patch()` in `raksa_core/verifier.py` closes sandbox 1, starts sandbox 2
with the patched bundle and new canary values, and asks four deterministic
questions: does the health route answer 200, does every exploit that worked
before still fail to capture a canary, does every promoted smoke request still
behave as its baseline (`raksa_core/oracles.py`), and where the fixture defines
one, does the owner still read their own secret. `patch_is_verified()` is the
only function that decides `PATCHED_VERIFIED`. A canary of sandbox 1 in a
response of sandbox 2 raises `CrossSandboxLeakError`: an internal error, not a
verdict.

### Stage 5 — ledger

`LedgerStore.append()` in `raksa_core/ledger.py` writes the finished run as one
row of a hash-chained SQLite ledger, after every sandbox is closed, for every
outcome. The export in `raksa_core/report.py` renders the same `ScanResponse` as
JSON or Markdown.

## The two agents

### Attack agent

`generate_attack_plan()` in `raksa_core/agents/attacker.py`, prompt built by
`build_attack_prompt()` in `raksa_core/agents/prompts.py`.

| | |
| --- | --- |
| Input | The source with comments redacted and fenced (`raksa_core/sanitizer.py`), the routes and flagged sinks of recon, tenant A's credentials, the resource ids tenant A knows, and the path of the canary file |
| Structured output | `AttackPlan`: at most 8 `HttpAttackSpec` attacks and 4 `HttpRequestSpec` benign smoke requests (`raksa_core/schemas.py`, `raksa_core/agents/prompts.py`) |
| What it may not see | Any canary value, and tenant B's credentials. The function has no parameter for either, so neither can reach the prompt (`raksa_core/agents/attacker.py`). It sees the canary file path, never its content |
| What overrules it | `validate_attack_plan()` in `raksa_core/attack_guard.py` drops an absolute URL, an oversized body, a request that reaches no known route and anything over the limit, and strips every credential from an `idor` attack, because the harness sets tenant A's credentials itself. `select_attacks()` in `raksa_core/agents/attacker.py` keeps one attack per sink and lists the sinks left bare as `unresolved_sinks`. The orchestrator then keeps only attacks of testable classes (`_runnable_attacks()`). A dropped request is logged with its reason, never counted as a pass |

### Patch agent

`propose_patch()` in `raksa_core/agents/remediator.py`, prompt built by
`build_patch_prompt()` in `raksa_core/agents/prompts.py`.

| | |
| --- | --- |
| Input | The source with comments redacted and fenced, the sinks recon flagged, the sinks an exploit confirmed, the redacted transcripts of the exploit, and on a retry the failure reason of the oracle |
| Structured output | `PatchProposal`: `SearchReplaceEdit` entries plus an `ImpactCard` of three plain-English fields (`raksa_core/schemas.py`) |
| What it may not see | Any canary value: the function has no parameter for one. Transcripts are already redacted (`raksa_core/transcript.py`), request headers are left out, at most 4 exploit transcripts are sent and a response body is cut to 2000 characters (`raksa_core/agents/prompts.py`) |
| What overrules it | `apply_edits()` in `raksa_core/patching.py` refuses an edit that is ambiguous, partial or breaks the syntax. `lint_patch()` in `raksa_core/patch_lint.py` refuses a patch that names the harness, filters on a canary's shape, edits a seeding line, adds an import the image does not have, or removes a route. `_checked_card()` in `raksa_core/agents/remediator.py` redacts the card and refuses one that claims the patch was verified. The harness, not the model, writes the verification sentence into the card (`_with_proof()` in `raksa_core/orchestrator.py`) |

## State

### What one scan keeps

One scan is a `_Scan` object in `raksa_core/orchestrator.py` that lives only for
the duration of `run_gate()`:

- `StaticScanResult` from recon, and `unresolved_sinks`.
- The confirmed exploits and the sinks they prove, and the promoted benign
  baseline with its responses.
- `transcripts`: the redacted proof, at most 8 exploit exchanges and 4 baseline
  exchanges, each body cut to 4 KB around the capture and marked with
  `[BODY_CUT]` (`raksa_core/transcript.py`).
- Five `StageTrace` entries with status, latency, model, token counts and a
  detail line (`raksa_core/schemas.py`).
- The canary values of the current sandbox in a `CanarySet`
  (`raksa_core/sandbox/base.py`), registered with the scan's `Redactor` the
  moment they exist (`raksa_core/sandbox/canary.py`,
  `raksa_core/redaction.py`).
- The budget counters: seconds, model calls, provider errors, patch attempts
  (`raksa_core/budget.py`).
- The chosen runner, its `ExecutionMode`, and the open sandbox sessions.

The API keeps finished scans in memory only as a bounded cache
(`api/scans.py`); the ledger is the durable record.

### What the retry gets

The retry is the second patch attempt, and it gets one extra thing: a failure
reason string built by `_feedback()` in `raksa_core/orchestrator.py`. That
string names the check that failed, the request line, the expected result and
the actual status, taken from `DualOracleResult.failure_reason`
(`raksa_core/verifier.py`) and the statuses the verifier observed. It goes
through the redactor before it is returned, and the prompt cuts it to 500
characters (`raksa_core/agents/prompts.py`).

The retry does not get the canary values, the raw response bodies or the previous
diff. It gets the same source, the same confirmed sinks and the redacted
transcripts of the run.

### What the ledger stores

One row per finished scan: `seq`, `scan_id`, `prev_hash`, `run_digest` and the
payload, which is the whole `ScanResponse` except `run_digest` itself
(`raksa_core/ledger.py`). The payload is redacted again by the ledger's own
redactor, written as canonical JSON, and its digest is
`sha256(prev_hash + payload)`. Triggers make the table append-only, and
`verify_ledger()` recomputes the chain. Its limit, stated in the module: whoever
can write the file can rebuild the chain, and the newest rows can be cut off
without a trace.

## Failure handling

### Budgets

`ScanBudget` in `raksa_core/budget.py` is the one place that decides whether the
scan may take another step. The scan timeout, the call limit and the patch
attempt limit are settings (`raksa_core/settings.py`); the rest are constants of
`raksa_core/budget.py`.

| Limit | Default | Where it is enforced |
| --- | --- | --- |
| Whole scan | 60 s | Deadline of `ScanBudget`; every method checks it first |
| Model calls | 8 per scan | `record_llm_call()`, one count per agent call, not per provider request |
| Consecutive provider errors | 3 | `record_provider_error()`, reset by a success |
| Patch attempts | 2 per scan | `MAX_PATCH_ATTEMPTS` in `raksa_core/orchestrator.py`, which caps the setting |
| Stage time | A share of the time that is left: recon 0.05, attack 0.40, remediation 0.25, verification 0.25, ledger 0.05 | `STAGE_SHARES` in `raksa_core/budget.py`, applied with `asyncio.timeout` by `_stage_time()` |

The two patch stages split the patch phase per attempt: the window is reserved
when the first attempt starts, so the second attempt knows how much time it
needs before it starts. Another attempt starts only while the remaining time
covers one window plus the ledger's reserve (`can_start_patch_attempt()`).
Inside one agent call the client retries a transient provider error with
exponential backoff, up to three provider attempts per model
(`raksa_core/llm_client.py`); the budget counts the agent call once.

### The fallback model

`OpenAICompatibleLLM.complete()` in `raksa_core/llm_client.py` tries
`RAKSA_LLM_MODEL` and then `RAKSA_FALLBACK_MODEL`, each with its own attempts.
A response that does not parse into the requested contract is sent back for at
most two repair attempts. Every provider failure leaves the module as one
`LLMProviderError` that carries no prompt, key, response body or provider
message. A scan with no model configured raises the same error before any
request is made (`raksa_core/llm_client.py`), and `raksa gate` with no API key
answers every call with that error instead of crashing (`raksa_cli/main.py`).

### Each `DegradedReason`

Six values are in the contract (`raksa_core/schemas.py`). A degraded scan has
verdict `ERROR_DEGRADED`, `execution_mode` `DEGRADED_STATIC_ONLY` and status
`COMPLETED`; the response validators refuse any other combination. The table
that maps an exception to its reason is `EXCEPTION_REASONS` in
`raksa_core/errors.py`.

| Reason | Raised by | Meaning |
| --- | --- | --- |
| `UNSEEDABLE_DYNAMIC_CHECK` | `plan_seeding()` in `raksa_core/seeding.py`, via `DegradedError` in `raksa_core/orchestrator.py` | No flagged class has a usable secret, or the target hard-depends on a service outside the sandbox |
| `SANDBOX_UNAVAILABLE` | `SandboxUnavailableError` (`raksa_core/sandbox/base.py`), `UnsuitableHostError` (`raksa_core/sandbox/_raksa_launch.py`), `DaytonaCallError` (`raksa_core/sandbox/daytona_factory.py`), `SnapshotBuildError` (`raksa_core/sandbox/daytona_template.py`) | No runner can start a sandbox on this machine, or none is left for the patched target |
| `SANDBOX_BOOT_ERROR` | `SandboxBootError` (`raksa_core/sandbox/base.py`), `BootError` (`raksa_core/sandbox/_raksa_boot.py`), `LaunchError` (`raksa_core/sandbox/_raksa_launch.py`) | The sandbox started, but the boot script raised or the target did not answer the health route in time; the report carries the runner's redacted boot failure message (first line, cut to 200 characters), or `the target did not start` when the runner has no message |
| `LLM_PROVIDER_ERROR` | `LLMProviderError` in `raksa_core/llm_client.py` and `raksa_core/budget.py` | Every configured model failed, or no model is configured |
| `SCAN_TIMEOUT` | `ScanTimeoutError`, `LLMCallLimitError`, `ScanBudgetError` (`raksa_core/budget.py`), `TimeoutError` | The scan used its time, its model calls or its patch attempts |
| `UNSUPPORTED_DEPENDENCIES` | No code path raises it today | The value and its fixed sentence exist in `raksa_core/errors.py` and `raksa_core/report.py`; a target that needs a package the image lacks ends as `SANDBOX_BOOT_ERROR` |

Every other reason has one fixed sentence, `REVIEW_REASONS` in
`raksa_core/errors.py`, so a degraded report for those reasons carries no
provider text and no target detail. `SANDBOX_BOOT_ERROR` instead carries the
runner's redacted boot failure message in `review_reason` (see
`_start_sandbox()` in `raksa_core/orchestrator.py`), with `the target did not
start` only as a fallback. An exception outside the table is unknown: the scan
ends as status `FAILED` with a logged error id and no verdict. A failure after a
confirmed exploit keeps the finding and ends as `NEEDS_HUMAN_REVIEW`.

## What Raksa cannot test today

- **A target that needs an external database, cache or identity provider.** The
  sandbox has no network egress, so the target cannot start, and the run is
  `ERROR_DEGRADED` with `UNSEEDABLE_DYNAMIC_CHECK`. Detected statically from a
  connection string, a client constructor or a required environment variable
  (`raksa_core/seeding.py`).
- **An application whose data cannot be seeded.** An in-memory store is
  recognised only at module level, a record only when it is a dict literal with a
  string owner field, and the marker has to be at least 16 characters and absent
  from the source. A class with no usable secret is never tested and its sinks
  stay in `unresolved_sinks` (`raksa_core/seeding.py`).
- **A target that is not a Python FastAPI application.** The loader reads Python
  files, and the boot script looks for a `FastAPI` instance, an app factory or a
  mounted `APIRouter` (`raksa_core/loader.py`,
  `raksa_core/sandbox/_raksa_boot.py`).
- **Any vulnerability class other than the four.** `VulnClass` in
  `raksa_core/schemas.py` is `idor`, `sqli`, `cmdi` and `path_traversal`, and the
  sink finders in `raksa_core/recon/sinks/` are those four.
- **Behaviour that needs a real network, database or service.** The sandbox
  blocks egress; the report says so on every verdict (`raksa_core/report.py`).
- **A second canary at a random path.** `random_canary_path()` exists in
  `raksa_core/variants.py`, but the sandbox runners plant the four canaries of
  `CanarySet` and nothing else, so it is not used yet (`raksa_core/orchestrator.py`,
  module docstring).
- **A patch that hides a reference built at run time.** `lint_patch()` reads
  source text and syntax, not behaviour; the positive control and the smoke
  comparison are the next line of defence (`raksa_core/patch_lint.py`).
- **A wrong value inside a correct JSON shape.** Smoke requests are compared by
  status and shape, not by value (`raksa_core/oracles.py`).
- **More than this run.** `PASS_NO_EXPLOIT_CONFIRMED` means that this run found
  no working exploit, nothing more (`raksa_core/report.py`).
- **A tamper-proof ledger.** The hash chain shows accidental or partial change,
  not a determined owner (`raksa_core/ledger.py`).

## How to run it

`raksa gate` is the command of Flow 2. The full setup is in
[self-hosting.md](self-hosting.md); the short version:

```bash
uv sync --locked --all-extras
docker build -f raksa_core/sandbox/docker.Dockerfile -t raksa-sandbox:local raksa_core/sandbox
export RAKSA_LLM_API_KEY=... RAKSA_LLM_MODEL=...
uv run raksa gate fixtures/idor-invoice
```

`raksa gate` takes `--no-patch`, `--git-diff`, `--base`, `--fail-open`,
`--json`, `--report` and `--apply` (`raksa_cli/main.py`). The exit code is
`0` for `PASS_NO_EXPLOIT_CONFIRMED`, `1` for `BLOCKED_EXPLOIT_CONFIRMED`,
`PATCHED_VERIFIED` and `NEEDS_HUMAN_REVIEW`, and `2` for `ERROR_DEGRADED`
(`raksa_cli/exit_codes.py`). The REST API and the dashboard call the same
`run_gate()` (`api/scans.py`, `api/main.py`), and `raksa mcp` serves Flow 1 only
(`raksa_mcp/server.py`).

Settings are read once from the environment by `raksa_core/settings.py`; the
model and the runner are chosen by the process, never by the request
(`raksa_core/sandbox/selection.py`, `api/scans.py`).
