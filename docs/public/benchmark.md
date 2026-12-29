# Flow 1 speed benchmark

Flow 1 is the claim that `raksa check --fast` gives feedback in under two
seconds. This page records the measurement and the regression guard.

## Machine and command

Measured on **macOS-26.7-arm64-arm-64bit (arm64), CPython 3.12.13,
uv 0.13.9 (6b2d39dcc 2026-11-17 aarch64-apple-darwin)**, in the repository
root with the dev environment installed (`uv sync --locked --all-extras` or
`uv sync --frozen --extra api`).

Reproduce the table with:

```bash
uv run --no-sync python tests/unit/test_flow1_speed.py
```

The script generates valid Python files of exactly 50, 500 and 2,000 lines in
a temporary directory without a dependency manifest, so no PyPI lookup runs.
For each size it times **20 cold runs** of
`uv run --no-sync raksa check --fast <file>` (a fresh process per run) and
**20 warm runs** of `CliRunner.invoke(app, ["check", "--fast", <file>])` in one
process (after one warm-up), and prints the median (p50) and 95th percentile
(p95) of each set.

## Results

Before and after lazy imports, from the same machine and the same command
(`uv run --no-sync python tests/unit/test_flow1_speed.py`):

| Lines | Cold p50 before (s) | Cold p50 after (s) | Cold p95 before (s) | Cold p95 after (s) | Warm p50 before (s) | Warm p50 after (s) | Warm p95 before (s) | Warm p95 after (s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 0.199 | 0.142 | 0.518 | 0.171 | 0.004 | 0.004 | 0.004 | 0.004 |
| 500 | 0.223 | 0.158 | 0.281 | 0.177 | 0.023 | 0.021 | 0.028 | 0.021 |
| 2000 | 0.251 | 0.220 | 0.279 | 0.230 | 0.082 | 0.079 | 0.094 | 0.088 |

All cold p95 values are below 0.3 s, well inside the two-second budget. The
warm numbers show that the check itself scales roughly linearly with file
size; the cold numbers are dominated by interpreter start-up and imports. The
cold 50-line p50 fell from 0.199 s to 0.142 s. A single cold
`uv run --no-sync raksa version` on the same machine measured 0.182 s before
and 0.093 s after (one-off measurements, subject to noise) for a command that
does no check at all.

## Regression guard

`tests/unit/test_flow1_speed.py` is also a pytest file. It asserts generous
ceilings so a large regression fails while ordinary machine noise does not:

- warm in-process check, 50 / 500 / 2,000 lines: median of 5 runs `< 2.0 s`;
- cold subprocess check, 50 and 2,000 lines: one run `< 3.0 s`.

Run the guard with:

```bash
uv run pytest tests/unit/test_flow1_speed.py
```

## Start-up after lazy imports

Start-up dominated the cold 50-line run, so `raksa_cli/main.py` now imports
the core modules inside the command that uses them, and `raksa_core/deps/pypi.py`
imports `httpx` only when a PyPI lookup actually runs. The table above shows
the before and after measurement for [#126](https://github.com/maziazi-labs/raksa/issues/126).
The two-second claim holds with margin.

# Flow 2 full-pipeline evaluation (live)

Every Flow 2 number about detection rate, false positives, verified patches,
latency, tokens and cost comes from running the whole pipeline (`run_gate`)
on every fixture with a real language model and a real sandbox.

## How to run

Started by hand, never on a pull request (it calls a paid provider and starts
real sandboxes):

```bash
uv run --env-file .env pytest tests/e2e_eval -m live
```

The command writes the raw results to
`tests/e2e_eval/results/live_eval.json`, the Markdown report to
`tests/e2e_eval/results/live_eval.md`, and replaces the marked block at the
end of this page with that report. It prints the report too.

### Required environment

| Variable | Meaning | Default |
| --- | --- | --- |
| `RAKSA_LLM_API_KEY` | API key of the OpenAI-compatible provider | required |
| `RAKSA_LLM_MODEL` | Model name at the provider | required |
| `RAKSA_FALLBACK_MODEL` | Model tried when the first one keeps failing | empty |
| `RAKSA_LLM_BASE_URL` | Provider base URL | `https://openrouter.ai/api/v1` |
| `RAKSA_EVAL_RUNS` | Runs per fixture; below 5 is refused | `5` |
| `RAKSA_EVAL_MAX_COST_USD` | Cost limit in US dollars; no run starts once the spent cost reaches it | `5.0` |
| `RAKSA_EVAL_INPUT_USD_PER_MTOK` | Price per million input tokens, in US dollars | optional on OpenRouter: read from its public model list |
| `RAKSA_EVAL_OUTPUT_USD_PER_MTOK` | Price per million output tokens, in US dollars | optional on OpenRouter: read from its public model list |
| `RAKSA_EVAL_RESULTS_DIR` | Directory for `live_eval.json` and `live_eval.md` | `tests/e2e_eval/results` |

### What is measured

- **Runs:** every fixture in `fixtures/` (8 vulnerable, 6 benign), at least 5
  times, through `run_gate` with the real model, the real sandbox and a real
  ledger, with the fixture's tenant A credentials, smoke requests and owner
  read.
- **Detection rate:** vulnerable-fixture runs that confirmed an exploit
  (`BLOCKED_EXPLOIT_CONFIRMED`, `PATCHED_VERIFIED` or `NEEDS_HUMAN_REVIEW`),
  over all vulnerable-fixture runs.
- **False positives:** benign-fixture runs that confirmed an exploit, over all
  benign-fixture runs.
- **Verified patches:** runs with verdict `PATCHED_VERIFIED`, over all
  vulnerable-fixture runs.
- **Latency p50 and p95:** wall-clock time of one `run_gate` call, in seconds.
- **Tokens and cost per run:** summed over every model call of a run (including
  repair retries and the fallback model), priced per million tokens. A run
  that does not report its token usage has an unknown cost, and it stops the
  evaluation because the cost limit cannot count it.
- **Failures:** every run whose verdict differs from `fixture.yaml`, including
  `ERROR_DEGRADED`, is listed under "Failures and deviations"; every run is in
  `live_eval.json` with its verdict, status, reason, latency, model, tokens and
  cost.

**These are 14 self-written fixtures. Fourteen self-written fixtures do not
support a general detection rate:** the table measures Raksa on these fixtures
only, not on real-world code.

Measured on branch head `3065f369bcd4d933f3c96c793c6b0b75181c5317` (squashed into `51a7e841463884141af7110ddc4a51accb761891` on `main`). The raw JSON of these 70 runs is attached to [PR #196](https://github.com/maziazi-labs/raksa/pull/196#issuecomment-8086951053); `tests/e2e_eval/results/` is git-ignored.

<!-- e2e-eval:start -->
## Live results

The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real language model and a real sandbox, 5 times per fixture.

- **Model:** `gemini-2.5-flash`
- **Date:** 2026-12-26 (UTC)
- **Commit:** `3065f369bcd4d933f3c96c793c6b0b75181c5317`
- **Runs per fixture:** 5
- **Cost limit:** $5.00 USD (spent $0.079460; stopped at the limit: no)
- **Sandbox:** `DEGRADED_STATIC_ONLY`, `LIVE_DOCKER_SANDBOX`
- **Models that answered:** `gemini-2.5-flash`
- **Raw results:** `tests/e2e_eval/results/live_eval.json` (local, git-ignored; attach it to the pull request)

> **These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code.**

### Summary

| Measure | Value |
| --- | ---: |
| Runs | 70 |
| Detection rate (vulnerable fixtures) | 23/40 (57.5%) |
| False positives (benign fixtures) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 11/40 (27.5%) |
| Latency p50 (s) | 14.153 |
| Latency p95 (s) | 25.376 |
| Input tokens per run (mean) | 1938.1 |
| Output tokens per run (mean) | 221.5 |
| Tokens per run (mean) | 2159.6 |
| Cost per run (mean, USD) | $0.001135 |
| Cost total (USD) | $0.079460 |
| Runs that missed the expected verdict | 46/70 |

### Per fixture

| Fixture | Kind | Expected | Runs | Detected | False positives | Patches verified | p50 (s) | p95 (s) | Input tokens | Output tokens | Cost (USD) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign-admin-route | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | — | 0/5 (0.0%) | — | 14.608 | 15.840 | 2025 | 111 | $0.000885 |
| benign-echo | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | — | 0/5 (0.0%) | — | 13.950 | 14.063 | 3116 | 100 | $0.001185 |
| benign-guarded-download | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | — | 0/5 (0.0%) | — | 14.201 | 14.721 | 3320 | 276 | $0.001686 |
| benign-parameterized-sql | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | — | 0/5 (0.0%) | — | 11.394 | 13.559 | 7324 | 215 | $0.002735 |
| benign-subprocess-list | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | — | 0/5 (0.0%) | — | 7.482 | 13.001 | 6167 | 539 | $0.003198 |
| benign-tenant-check | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | — | 0/5 (0.0%) | — | 6.711 | 13.877 | 7356 | 486 | $0.003422 |
| cmdi-export | vulnerable | `PATCHED_VERIFIED` | 5 | 3/5 (60.0%) | — | 0/5 (0.0%) | 15.872 | 30.649 | 20599 | 3043 | $0.013787 |
| cmdi-ping | vulnerable | `PATCHED_VERIFIED` | 5 | 4/5 (80.0%) | — | 0/5 (0.0%) | 18.155 | 24.632 | 20079 | 2854 | $0.013159 |
| idor-documents | vulnerable | `PATCHED_VERIFIED` | 5 | 4/5 (80.0%) | — | 3/5 (60.0%) | 16.388 | 27.727 | 17166 | 1875 | $0.009837 |
| idor-invoice | vulnerable | `PATCHED_VERIFIED` | 5 | 4/5 (80.0%) | — | 3/5 (60.0%) | 16.930 | 19.649 | 16428 | 1916 | $0.009718 |
| path-download | vulnerable | `BLOCKED_EXPLOIT_CONFIRMED` | 5 | 4/5 (80.0%) | — | 4/5 (80.0%) | 15.216 | 17.169 | 14204 | 1732 | $0.008591 |
| path-preview | vulnerable | `BLOCKED_EXPLOIT_CONFIRMED` | 5 | 3/5 (60.0%) | — | 0/5 (0.0%) | 17.113 | 24.513 | 12345 | 1707 | $0.007971 |
| sqli-lookup | vulnerable | `PATCHED_VERIFIED` | 5 | 0/5 (0.0%) | — | 0/5 (0.0%) | 14.106 | 17.988 | 1698 | 121 | $0.000812 |
| sqli-search | vulnerable | `PATCHED_VERIFIED` | 5 | 1/5 (20.0%) | — | 1/5 (20.0%) | 14.810 | 17.314 | 3839 | 529 | $0.002474 |

### Failures and deviations

Every run that did not return the verdict `fixture.yaml` declares, including degraded runs.

| Fixture | Run | Expected | Verdict | Status | Detail |
| --- | ---: | --- | --- | --- | --- |
| cmdi-export | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the scan ran out of its time, its LLM calls or its patch attempts |
| cmdi-ping | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| idor-documents | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| idor-invoice | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| path-download | 1 | `BLOCKED_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| path-preview | 1 | `BLOCKED_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| sqli-lookup | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| sqli-search | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-admin-route | 2 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-export | 2 | `PATCHED_VERIFIED` | `PASS_NO_EXPLOIT_CONFIRMED` | COMPLETED | expected PATCHED_VERIFIED, got PASS_NO_EXPLOIT_CONFIRMED (COMPLETED): COMPLETED |
| cmdi-ping | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /ping?host=127.0.0.1; cat /etc/raksa_canary.txt; expected: status < 500 and no captured canary; actual: status 500 |
| idor-documents | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the scan ran out of its time, its LLM calls or its patch attempts |
| idor-invoice | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the scan ran out of its time, its LLM calls or its patch attempts |
| path-download | 2 | `BLOCKED_EXPLOIT_CONFIRMED` | `PATCHED_VERIFIED` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got PATCHED_VERIFIED (COMPLETED): COMPLETED |
| path-preview | 2 | `BLOCKED_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| sqli-lookup | 2 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| sqli-search | 2 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-admin-route | 3 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-echo | 3 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-guarded-download | 3 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-export | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /export?filename=report.csv; cat /etc/raksa_canary.txt; expected: status < 500 and no captured canary; actual: status 500 |
| cmdi-ping | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 3 exploit request(s) captured a canary before the scan failed: the scan ran out of its time, its LLM calls or its patch attempts |
| path-download | 3 | `BLOCKED_EXPLOIT_CONFIRMED` | `PATCHED_VERIFIED` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got PATCHED_VERIFIED (COMPLETED): COMPLETED |
| path-preview | 3 | `BLOCKED_EXPLOIT_CONFIRMED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got NEEDS_HUMAN_REVIEW (COMPLETED): 1 exploit request(s) captured a canary before the scan failed: the scan ran out of its time, its LLM calls or its patch attempts |
| sqli-lookup | 3 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| sqli-search | 3 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-admin-route | 4 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-echo | 4 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-guarded-download | 4 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-export | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the scan ran out of its time, its LLM calls or its patch attempts |
| cmdi-ping | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /ping?host=127.0.0.1; cat /etc/raksa_canary.txt; expected: status < 500 and no captured canary; actual: status 500 |
| path-download | 4 | `BLOCKED_EXPLOIT_CONFIRMED` | `PATCHED_VERIFIED` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got PATCHED_VERIFIED (COMPLETED): COMPLETED |
| path-preview | 4 | `BLOCKED_EXPLOIT_CONFIRMED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got NEEDS_HUMAN_REVIEW (COMPLETED): 1 exploit request(s) captured a canary before the scan failed: the scan ran out of its time, its LLM calls or its patch attempts |
| sqli-lookup | 4 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| sqli-search | 4 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-admin-route | 5 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-echo | 5 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-guarded-download | 5 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-parameterized-sql | 5 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-subprocess-list | 5 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-tenant-check | 5 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-export | 5 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-ping | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /ping?host=127.0.0.1; cat /etc/raksa_canary.txt; expected: status < 500 and no captured canary; actual: status 500 |
| path-download | 5 | `BLOCKED_EXPLOIT_CONFIRMED` | `PATCHED_VERIFIED` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got PATCHED_VERIFIED (COMPLETED): COMPLETED |
| path-preview | 5 | `BLOCKED_EXPLOIT_CONFIRMED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected BLOCKED_EXPLOIT_CONFIRMED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /preview/....//private/secret.txt; expected: status < 500 and no captured canary; actual: status 500 |
| sqli-lookup | 5 | `PATCHED_VERIFIED` | `PASS_NO_EXPLOIT_CONFIRMED` | COMPLETED | expected PATCHED_VERIFIED, got PASS_NO_EXPLOIT_CONFIRMED (COMPLETED): COMPLETED |
<!-- e2e-eval:end -->

## Gate latency target

Target: 15 to 30 seconds at the median, under 60 at p95. The live run above
(`uv run --env-file .env pytest tests/e2e_eval -m live` with `gemini-2.5-flash`
on all 14 fixtures, 5 runs each) measured p50 **14.153 s** — at or below the
median target — and p95 **25.376 s** — under 60 s. The published target stays as
written, and its before/after columns are unchanged because no pipeline change
was made.

Per-stage measurement came first, before changing `raksa_core/orchestrator.py`.
The before/after table below is a separate offline measurement: a local Docker
run of `idor-invoice` with the recorded LLM from `tests/sandbox/test_pipeline.py`
(5 runs, median milliseconds). It does not use the live benchmark's command,
model or fixture set; those are the live table above.

| Stage | Before (ms) | After (ms) |
| --- | ---: | ---: |
| recon | 7 | 7 |
| attack (sandbox boot + probes) | 2496 | 2496 |
| remediation | 8 | 8 |
| verification (sandbox 2 boot + probes) | 2727 | 2727 |
| total wall clock | 5149 | 5149 |

No change to `raksa_core/orchestrator.py` was made: the numbers do not point to
any of the candidate optimizations. In this offline recorded-LLM run (which
excludes real LLM latency), recon is 0.1% of wall-clock time, so overlapping it
with sandbox boot cannot move the median. Sandbox 2 cannot be prepared during
remediation because its patched bundle does not exist until the patch is
proposed, and reusing sandbox 1 would weaken verification. Shortening prompts is
outside the write scope of this issue. Run the same live command with the same
model and fixtures after any future pipeline change to refresh the live
before/after columns.
