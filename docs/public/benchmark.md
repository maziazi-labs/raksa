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

| Lines | Cold p50 before (s) | Cold p50 after (s) | Cold p95 before (s) | Cold p95 after (s) | Warm p50 before (s) | Warm p50 after (s) | Warm p95 before (s) | Warm p95 after (s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 0.199 | 0.142 | 0.518 | 0.171 | 0.004 | 0.004 | 0.004 | 0.004 |
| 500 | 0.223 | 0.158 | 0.281 | 0.177 | 0.023 | 0.021 | 0.028 | 0.021 |
| 2000 | 0.251 | 0.220 | 0.279 | 0.230 | 0.082 | 0.079 | 0.094 | 0.088 |

All cold p95 values are below 0.3 s, well inside the two-second budget. The
warm numbers show that the check itself scales roughly linearly with file
size; the cold numbers are dominated by interpreter start-up and imports. The
cold 50-line p50 fell from 0.199 s to 0.142 s, below the previously published
0.165 s. A single cold `uv run --no-sync raksa version` on the same machine
measured 0.182 s before and 0.093 s after (one-off measurements, subject to
noise) for a command that does no check at all.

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
real sandboxes). Run the same measurement on both sandboxes the demo can use:

```bash
# Local Docker sandbox
RAKSA_SANDBOX_PREFERENCE=docker RAKSA_EVAL_RESULTS_DIR=tests/e2e_eval/results/docker \
  RAKSA_EVAL_INPUT_USD_PER_MTOK=0.30 RAKSA_EVAL_OUTPUT_USD_PER_MTOK=2.50 \
  uv run --env-file .env pytest tests/e2e_eval/test_full_pipeline.py -m live

# Daytona cloud sandbox (the hosted demo runs on Daytona)
RAKSA_SANDBOX_PREFERENCE=daytona RAKSA_EVAL_RESULTS_DIR=tests/e2e_eval/results/daytona \
  RAKSA_EVAL_INPUT_USD_PER_MTOK=0.30 RAKSA_EVAL_OUTPUT_USD_PER_MTOK=2.50 \
  uv run --env-file .env pytest tests/e2e_eval/test_full_pipeline.py -m live
```

Each command writes the raw results to `live_eval.json` and the Markdown report
to `live_eval.md` under its results directory, prints the report, and replaces
the marked block at the end of this page with that report. The two commands
were run separately and their reports are combined below.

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
| `RAKSA_SANDBOX_PREFERENCE` | Sandbox runner to force: `docker` or `daytona` | auto: Daytona when its key is set, then Docker |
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
- **Latency p50 and p95:** wall-clock time of one `run_gate` call, in seconds,
  reported separately for completed runs (a verdict other than
  `ERROR_DEGRADED`) and degraded runs (`ERROR_DEGRADED`, for example a scan
  cut by its timeout). The earlier page mixed both in one median.
- **Tokens and cost per run:** summed over every model call of a run (including
  repair retries and the fallback model), priced per million tokens. A run
  that does not report its token usage has an unknown cost, and it stops the
  evaluation because the cost limit cannot count it.
- **Failures:** every run whose verdict differs from `fixture.yaml`, including
  `ERROR_DEGRADED`, is listed under "Failures and deviations"; every run is in
  `live_eval.json` with its verdict, status, reason, latency, model, tokens and
  cost.

### Expected verdict of the path fixtures

`path-download` and `path-preview` declared
`expected_verdict: BLOCKED_EXPLOIT_CONFIRMED`. The evaluation runs the whole
gate with patching enabled (`run_gate` with `patch=True`). In that mode a
confirmed exploit whose patch passes the fresh-sandbox oracle ends as
`PATCHED_VERIFIED`; `BLOCKED_EXPLOIT_CONFIRMED` is returned only when patching
is off or the confirmed exploit matches no static sink, so no patch was tried.
Declaring `BLOCKED_EXPLOIT_CONFIRMED` therefore made every verified patch on
those two fixtures count as a miss. Their `expected_verdict` is now
`PATCHED_VERIFIED`, like the other six vulnerable fixtures.

This fixes a wrong expectation, not a number: `BLOCKED_EXPLOIT_CONFIRMED` and
`PATCHED_VERIFIED` both count as detected, and a verified patch already counted
as a verified patch. It does lower the "runs that missed the expected verdict"
count for the runs that verified a patch, because those runs were previously
judged against the wrong label. Their raw verdicts are unchanged in the JSON.

**These are 14 self-written fixtures. Fourteen self-written fixtures do not
support a general detection rate:** the table measures Raksa on these fixtures
only, not on real-world code.

The previous measurement (branch head `3065f369bcd4d933f3c96c793c6b0b75181c5317`,
squashed into `51a7e841463884141af7110ddc4a51accb761891` on `main`, Docker only,
2026-12-26) keeps its numbers in the Before column below; the raw JSON of those
70 runs is attached to [PR #196](https://github.com/maziazi-labs/raksa/pull/196#issuecomment-8086951053).

The new measurement ran on commit
`00f63aae0abe0a9f48a57461a6b563a86fd496f4` (which holds #200, #201 and #202) on
2026-12-29 (UTC) with `gemini-2.5-flash` (Google OpenAI-compatible endpoint),
14 fixtures × 5 runs = 70 runs on the local Docker sandbox and the same 70 runs
on the Daytona sandbox the hosted demo uses. Both raw JSON files are attached
to this pull request; `tests/e2e_eval/results/` is git-ignored.

The `#264` re-run ran on commit `c73642494aaae6c0ac73ec48f073cf2120ce877c`
(after #259, #260 and #263) on 2026-12-31 (UTC) with `gemini-2.5-flash` at
both `60s` (apples-to-apples against `00f63aa`) and `120s` timeouts: 14 fixtures
× 5 runs = 70 runs per suite (280 runs total). **Unmet requirement:** `#264`
calls for the `120s` Azure-profile suites to run with `RAKSA_FALLBACK_MODEL`
configured, but `RAKSA_FALLBACK_MODEL` was unset in the local `.env`, so model
failover remains unverified and `#264` stays open until those `120s` runs are
repeated with a fallback model.

<!-- e2e-eval:start -->
## Live results

All four suites ran the same 14 fixtures × 5 runs = 70 runs on commit
`c73642494aaae6c0ac73ec48f073cf2120ce877c` (after #259, #260 and #263) with
`gemini-2.5-flash` on 2026-12-31 (UTC). `RAKSA_FALLBACK_MODEL` was unset in
the local `.env`, so every run answered with `gemini-2.5-flash` alone.

### Docker sandbox (60s timeout)

The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real language model and a real sandbox, 5 times per fixture.

- **Model:** `gemini-2.5-flash`
- **Date:** 2026-12-31 (UTC)
- **Commit:** `c73642494aaae6c0ac73ec48f073cf2120ce877c`
- **Runs per fixture:** 5
- **Cost limit:** $5.00 USD (spent $0.115636; stopped at the limit: no)
- **Sandbox:** `DEGRADED_STATIC_ONLY`, `LIVE_DOCKER_SANDBOX`
- **Models that answered:** `gemini-2.5-flash`
- **Raw results:** `tests/e2e_eval/results/docker-60s/live_eval.json` (local, git-ignored; attach it to the pull request)

> **These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code.**

#### Summary

| Measure | Value |
| --- | ---: |
| Runs | 70 |
| Completed runs | 66 |
| Degraded runs | 4 |
| Detection rate (vulnerable fixtures) | 36/40 (90.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 32/40 (80.0%) |
| Latency p50, completed runs (s) | 6.085 |
| Latency p95, completed runs (s) | 11.263 |
| Latency p50, degraded runs (s) | 4.803 |
| Latency p95, degraded runs (s) | 5.019 |
| Input tokens per run (mean) | 2980.9 |
| Output tokens per run (mean) | 303.1 |
| Tokens per run (mean) | 3283.9 |
| Cost per run (mean, USD) | $0.001652 |
| Cost total (USD) | $0.115636 |
| Runs that missed the expected verdict | 8/70 |

#### Per fixture

| Fixture | Kind | Expected | Runs | Completed | Degraded | Detected | False positives | Patches verified | p50 completed (s) | p95 completed (s) | p50 degraded (s) | p95 degraded (s) | Input tokens | Output tokens | Cost (USD) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign-admin-route | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 3.082 | 5.763 | n/a | n/a | 10281 | 395 | $0.004072 |
| benign-echo | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.225 | 5.489 | n/a | n/a | 7979 | 270 | $0.003069 |
| benign-guarded-download | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 4.348 | 13.521 | n/a | n/a | 18964 | 2065 | $0.010852 |
| benign-parameterized-sql | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.193 | 3.261 | n/a | n/a | 9371 | 271 | $0.003489 |
| benign-subprocess-list | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.819 | 2.962 | n/a | n/a | 7891 | 618 | $0.003912 |
| benign-tenant-check | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.933 | 3.530 | n/a | n/a | 9393 | 467 | $0.003985 |
| cmdi-export | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 4/5 (80.0%) | 6.282 | 8.448 | 4.852 | 4.852 | 15256 | 1647 | $0.008694 |
| cmdi-ping | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 4/5 (80.0%) | 7.767 | 11.997 | 4.659 | 4.659 | 16618 | 2013 | $0.010018 |
| idor-documents | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 6.810 | 8.387 | n/a | n/a | 19909 | 1977 | $0.010915 |
| idor-invoice | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 6.244 | 9.997 | n/a | n/a | 18889 | 2146 | $0.011032 |
| path-download | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 4/5 (80.0%) | 6.824 | 8.131 | 4.755 | 4.755 | 14580 | 1761 | $0.008776 |
| path-preview | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 3/5 (60.0%) | 9.417 | 11.147 | 5.048 | 5.048 | 18389 | 2481 | $0.011719 |
| sqli-lookup | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 6.593 | 11.279 | n/a | n/a | 21194 | 2665 | $0.013021 |
| sqli-search | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 7.202 | 10.123 | n/a | n/a | 19947 | 2439 | $0.012082 |

#### Failures and deviations

Every run that did not return the verdict `fixture.yaml` declares, including degraded runs.

| Fixture | Run | Expected | Verdict | Status | Detail |
| --- | ---: | --- | --- | --- | --- |
| cmdi-export | 2 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |
| path-preview | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /preview/....//private/secret.txt; expected: status < 500 and no captured canary; actual: status 500 |
| sqli-lookup | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 7 exploit request(s) captured a canary before the scan failed: the language model provider failed |
| idor-invoice | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the language model provider failed |
| path-download | 4 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |
| path-preview | 4 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |
| cmdi-ping | 5 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |
| idor-documents | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the language model provider failed |

### Daytona sandbox (60s timeout)

The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real language model and a real sandbox, 5 times per fixture.

- **Model:** `gemini-2.5-flash`
- **Date:** 2026-12-31 (UTC)
- **Commit:** `c73642494aaae6c0ac73ec48f073cf2120ce877c`
- **Runs per fixture:** 5
- **Cost limit:** $5.00 USD (spent $0.129791; stopped at the limit: no)
- **Sandbox:** `LIVE_DAYTONA_SANDBOX`
- **Models that answered:** `gemini-2.5-flash`
- **Raw results:** `tests/e2e_eval/results/daytona-60s/live_eval.json` (local, git-ignored; attach it to the pull request)

> **These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code.**

#### Summary

| Measure | Value |
| --- | ---: |
| Runs | 70 |
| Completed runs | 70 |
| Degraded runs | 0 |
| Detection rate (vulnerable fixtures) | 40/40 (100.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 39/40 (97.5%) |
| Latency p50, completed runs (s) | 16.200 |
| Latency p95, completed runs (s) | 25.860 |
| Latency p50, degraded runs (s) | n/a |
| Latency p95, degraded runs (s) | n/a |
| Input tokens per run (mean) | 3254.6 |
| Output tokens per run (mean) | 351.1 |
| Tokens per run (mean) | 3605.7 |
| Cost per run (mean, USD) | $0.001854 |
| Cost total (USD) | $0.129791 |
| Runs that missed the expected verdict | 1/70 |

#### Per fixture

| Fixture | Kind | Expected | Runs | Completed | Degraded | Detected | False positives | Patches verified | p50 completed (s) | p95 completed (s) | p50 degraded (s) | p95 degraded (s) | Input tokens | Output tokens | Cost (USD) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign-admin-route | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 8.865 | 22.285 | n/a | n/a | 10281 | 663 | $0.004742 |
| benign-echo | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 6.836 | 27.348 | n/a | n/a | 7952 | 305 | $0.003148 |
| benign-guarded-download | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 10.514 | 12.983 | n/a | n/a | 18922 | 2229 | $0.011249 |
| benign-parameterized-sql | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 6.314 | 8.083 | n/a | n/a | 9362 | 268 | $0.003479 |
| benign-subprocess-list | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.317 | 9.868 | n/a | n/a | 7900 | 735 | $0.004208 |
| benign-tenant-check | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.533 | 10.302 | n/a | n/a | 9414 | 500 | $0.004074 |
| cmdi-export | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 16.055 | 18.986 | n/a | n/a | 19055 | 2086 | $0.010932 |
| cmdi-ping | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 17.082 | 19.564 | n/a | n/a | 18161 | 2092 | $0.010678 |
| idor-documents | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 20.630 | 26.815 | n/a | n/a | 22189 | 2639 | $0.013254 |
| idor-invoice | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 18.474 | 19.547 | n/a | n/a | 20818 | 2335 | $0.012083 |
| path-download | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 18.365 | 21.708 | n/a | n/a | 18466 | 2276 | $0.011230 |
| path-preview | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 21.438 | 26.514 | n/a | n/a | 22079 | 3117 | $0.014416 |
| sqli-lookup | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 18.255 | 22.168 | n/a | n/a | 23274 | 2993 | $0.014465 |
| sqli-search | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 17.030 | 26.362 | n/a | n/a | 19948 | 2340 | $0.011834 |

#### Failures and deviations

Every run that did not return the verdict `fixture.yaml` declares, including degraded runs.

| Fixture | Run | Expected | Verdict | Status | Detail |
| --- | ---: | --- | --- | --- | --- |
| path-preview | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /preview/....//private/secret.txt; expected: status < 500 and no captured canary; actual: status 500 |

### Docker sandbox (120s timeout)

The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real language model and a real sandbox, 5 times per fixture.

- **Model:** `gemini-2.5-flash`
- **Date:** 2026-12-31 (UTC)
- **Commit:** `c73642494aaae6c0ac73ec48f073cf2120ce877c`
- **Runs per fixture:** 5
- **Cost limit:** $5.00 USD (spent $0.122935; stopped at the limit: no)
- **Sandbox:** `DEGRADED_STATIC_ONLY`, `LIVE_DOCKER_SANDBOX`
- **Models that answered:** `gemini-2.5-flash`
- **Raw results:** `tests/e2e_eval/results/docker-120s/live_eval.json` (local, git-ignored; attach it to the pull request)

> **These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code.**

#### Summary

| Measure | Value |
| --- | ---: |
| Runs | 70 |
| Completed runs | 69 |
| Degraded runs | 1 |
| Detection rate (vulnerable fixtures) | 40/40 (100.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 39/40 (97.5%) |
| Latency p50, completed runs (s) | 5.751 |
| Latency p95, completed runs (s) | 13.321 |
| Latency p50, degraded runs (s) | 4.730 |
| Latency p95, degraded runs (s) | 4.730 |
| Input tokens per run (mean) | 3116.5 |
| Output tokens per run (mean) | 328.5 |
| Tokens per run (mean) | 3445.0 |
| Cost per run (mean, USD) | $0.001756 |
| Cost total (USD) | $0.122935 |
| Runs that missed the expected verdict | 2/70 |

#### Per fixture

| Fixture | Kind | Expected | Runs | Completed | Degraded | Detected | False positives | Patches verified | p50 completed (s) | p95 completed (s) | p50 degraded (s) | p95 degraded (s) | Input tokens | Output tokens | Cost (USD) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign-admin-route | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.872 | 4.802 | n/a | n/a | 10275 | 661 | $0.004735 |
| benign-echo | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.415 | 3.629 | n/a | n/a | 7997 | 270 | $0.003074 |
| benign-guarded-download | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 4.622 | 9.484 | n/a | n/a | 18999 | 2132 | $0.011030 |
| benign-parameterized-sql | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.633 | 3.253 | n/a | n/a | 9356 | 292 | $0.003537 |
| benign-subprocess-list | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 4 | 1 | — | 0/5 (0.0%) | — | 2.602 | 2.818 | 4.730 | 4.730 | 6326 | 447 | $0.003015 |
| benign-tenant-check | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 2.682 | 5.333 | n/a | n/a | 9423 | 553 | $0.004209 |
| cmdi-export | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 5.900 | 8.036 | n/a | n/a | 16902 | 1767 | $0.009488 |
| cmdi-ping | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 6.018 | 7.682 | n/a | n/a | 18161 | 2252 | $0.011078 |
| idor-documents | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 6.714 | 11.850 | n/a | n/a | 22186 | 2757 | $0.013548 |
| idor-invoice | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 5.888 | 11.355 | n/a | n/a | 20827 | 2409 | $0.012271 |
| path-download | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 6.780 | 14.512 | n/a | n/a | 18220 | 2224 | $0.011026 |
| path-preview | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 6.143 | 21.605 | n/a | n/a | 18143 | 2268 | $0.011113 |
| sqli-lookup | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 7.443 | 23.104 | n/a | n/a | 21398 | 2627 | $0.012987 |
| sqli-search | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 10.880 | 13.450 | n/a | n/a | 19945 | 2336 | $0.011823 |

#### Failures and deviations

Every run that did not return the verdict `fixture.yaml` declares, including degraded runs.

| Fixture | Run | Expected | Verdict | Status | Detail |
| --- | ---: | --- | --- | --- | --- |
| cmdi-export | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the language model provider failed |
| benign-subprocess-list | 3 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |

### Daytona sandbox (120s timeout)

The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real language model and a real sandbox, 5 times per fixture.

- **Model:** `gemini-2.5-flash`
- **Date:** 2026-12-31 (UTC)
- **Commit:** `c73642494aaae6c0ac73ec48f073cf2120ce877c`
- **Runs per fixture:** 5
- **Cost limit:** $5.00 USD (spent $0.132493; stopped at the limit: no)
- **Sandbox:** `LIVE_DAYTONA_SANDBOX`
- **Models that answered:** `gemini-2.5-flash`
- **Raw results:** `tests/e2e_eval/results/daytona-120s/live_eval.json` (local, git-ignored; attach it to the pull request)

> **These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code.**

#### Summary

| Measure | Value |
| --- | ---: |
| Runs | 70 |
| Completed runs | 70 |
| Degraded runs | 0 |
| Detection rate (vulnerable fixtures) | 40/40 (100.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 39/40 (97.5%) |
| Latency p50, completed runs (s) | 15.558 |
| Latency p95, completed runs (s) | 31.126 |
| Latency p50, degraded runs (s) | n/a |
| Latency p95, degraded runs (s) | n/a |
| Input tokens per run (mean) | 3284.7 |
| Output tokens per run (mean) | 362.9 |
| Tokens per run (mean) | 3647.6 |
| Cost per run (mean, USD) | $0.001893 |
| Cost total (USD) | $0.132493 |
| Runs that missed the expected verdict | 1/70 |

#### Per fixture

| Fixture | Kind | Expected | Runs | Completed | Degraded | Detected | False positives | Patches verified | p50 completed (s) | p95 completed (s) | p50 degraded (s) | p95 degraded (s) | Input tokens | Output tokens | Cost (USD) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign-admin-route | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.343 | 14.614 | n/a | n/a | 10284 | 742 | $0.004940 |
| benign-echo | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 6.288 | 6.654 | n/a | n/a | 7973 | 270 | $0.003067 |
| benign-guarded-download | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 10.489 | 12.459 | n/a | n/a | 18883 | 2006 | $0.010680 |
| benign-parameterized-sql | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.492 | 24.629 | n/a | n/a | 9383 | 322 | $0.003620 |
| benign-subprocess-list | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.337 | 10.970 | n/a | n/a | 7918 | 825 | $0.004438 |
| benign-tenant-check | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.232 | 7.878 | n/a | n/a | 9405 | 515 | $0.004109 |
| cmdi-export | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 19.128 | 24.770 | n/a | n/a | 23483 | 3053 | $0.014677 |
| cmdi-ping | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 18.657 | 25.471 | n/a | n/a | 18179 | 2356 | $0.011344 |
| idor-documents | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 17.228 | 42.989 | n/a | n/a | 22162 | 2722 | $0.013454 |
| idor-invoice | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 17.219 | 20.783 | n/a | n/a | 18780 | 1836 | $0.010224 |
| path-download | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 20.451 | 64.850 | n/a | n/a | 18220 | 2198 | $0.010961 |
| path-preview | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 23.241 | 31.933 | n/a | n/a | 22092 | 2952 | $0.014008 |
| sqli-lookup | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 20.593 | 30.195 | n/a | n/a | 23284 | 3189 | $0.014958 |
| sqli-search | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 5/5 (100.0%) | 16.418 | 18.160 | n/a | n/a | 19881 | 2420 | $0.012014 |

#### Failures and deviations

Every run that did not return the verdict `fixture.yaml` declares, including degraded runs.

| Fixture | Run | Expected | Verdict | Status | Detail |
| --- | ---: | --- | --- | --- | --- |
| path-preview | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /preview/....//private/secret.txt; expected: status < 500 and no captured canary; actual: status 500 |

<!-- e2e-eval:end -->

## Before and after

| Measure | Before (Docker, `3065f36`) | Docker `60s` (`00f63aa`) | Daytona `60s` (`00f63aa`) | Docker `60s` (`c736424`) | Daytona `60s` (`c736424`) | Docker `120s` (`c736424`) | Daytona `120s` (`c736424`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Runs | 70 | 70 | 70 | 70 | 70 | 70 | 70 |
| Completed runs | not reported | 66 | 58 | 66 | 70 | 69 | 70 |
| Degraded runs | 28 | 4 | 12 | 4 | 0 | 1 | 0 |
| Detection rate (vulnerable fixtures) | 23/40 (57.5%) | 38/40 (95.0%) | 34/40 (85.0%) | 36/40 (90.0%) | 40/40 (100.0%) | 40/40 (100.0%) | 40/40 (100.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 11/40 (27.5%) | 22/40 (55.0%) | 9/40 (22.5%) | 32/40 (80.0%) | 39/40 (97.5%) | 39/40 (97.5%) | 39/40 (97.5%) |
| Latency p50, completed runs (s) | not reported | 12.708 | 14.459 | 6.085 | 16.200 | 5.751 | 15.558 |
| Latency p95, completed runs (s) | not reported | 23.663 | 25.669 | 11.263 | 25.860 | 13.321 | 31.126 |
| Latency p50, degraded runs (s) | not reported | 26.483 | 42.566 | 4.803 | n/a | 4.730 | n/a |
| Latency p95, degraded runs (s) | not reported | 26.610 | 54.060 | 5.019 | n/a | 4.730 | n/a |
| Input tokens per run (mean) | 1938.1 | 2935.1 | 2600.1 | 2980.9 | 3254.6 | 3116.5 | 3284.7 |
| Output tokens per run (mean) | 221.5 | 311.3 | 269.3 | 303.1 | 351.1 | 328.5 | 362.9 |
| Tokens per run (mean) | 2159.6 | 3246.4 | 2869.4 | 3283.9 | 3605.7 | 3445.0 | 3647.6 |
| Cost per run (mean, USD) | $0.001135 | $0.001659 | $0.001453 | $0.001652 | $0.001854 | $0.001756 | $0.001893 |
| Cost total (USD) | $0.079460 | $0.116112 | $0.101727 | $0.115636 | $0.129791 | $0.122935 | $0.132493 |
| Runs that missed the expected verdict | 46/70 | 20/70 | 37/70 | 8/70 | 1/70 | 2/70 | 1/70 |

The Before column is the Docker-only measurement published in #197. Its 28
degraded runs were all `SCAN_TIMEOUT`; its old mixed median/p95 (`14.153 s` /
`25.376 s`) is retired in favour of the separate completed and degraded rows.
The Before `46/70` also counted verified patches on `path-download` and
`path-preview` as misses under the old expected label; the label decision is
explained above.

### Issue #264 failure breakdown and decision gate

Across all **280 runs** on commit `c736424` (total spend `$0.500855`,
`RAKSA_FALLBACK_MODEL` unset):

- **Verified patches:** `149/160` (`93.1%`) — **Docker `60s` 32/40 (80.0%)**, **Daytona `60s` 39/40 (97.5%)**, **Docker `120s` 39/40 (97.5%)**, **Daytona `120s` 39/40 (97.5%)**.
- **False positives:** `0/120` (`0.0%`).
- **Sandbox/boot errors** (`SANDBOX_UNAVAILABLE` / `SANDBOX_BOOT_ERROR`): `0/280` (`0.0%`).
- **Timeouts / stage budget exhausted** (`SCAN_TIMEOUT` / stage time): `0/280` (`0.0%`).
- **Patch `500` errors:** `3/280` (`1.1%`), all on `path-preview` (`GET /preview/....//private/secret.txt`).
- **LLM provider errors:** `9/280` (`3.2%`), all on Docker (`0` on Daytona); `RAKSA_FALLBACK_MODEL` was unset in the local `.env`, so fallback failover was not exercised.

**Decision gate:** Both `60s` suites meet **`>= 80%` verified patch rate** with
**`0/30` (0.0%) false positives**, **`0` sandbox/boot errors**, and
**`0` timeouts**. Based on this `60s` evidence, evidence-gated follow-ups
**#265** (L3 stderr traceback; patch `500` rate is `1.1% < 5%`) and **#266**
(speculative Sandbox #2 pre-boot; Daytona `60s` is `97.5%` with `0` boot
timeouts) can be closed as unnecessary (YAGNI).

**Unmet `#264` requirement (follow-up):** The `120s` Azure-profile suites above
ran without `RAKSA_FALLBACK_MODEL` configured, so they do **not** satisfy the
fallback-model acceptance criterion or validate failover behavior. Keep `#264`
open until the `120s` matrix is re-run with `RAKSA_FALLBACK_MODEL` set.

## Gate latency target

Target: 15 to 30 seconds at the median, under 60 at p95. The earlier page
claimed p50 14.153 s met the target, but that median mixed the 28 runs that
ended `ERROR_DEGRADED` with the runs that reached a verdict. On the new run
(commit `00f63aae0abe0a9f48a57461a6b563a86fd496f4`, 2026-12-29,
`gemini-2.5-flash`, 14 fixtures × 5 runs per sandbox), completed runs only
measured p50 **12.708 s** / p95 **23.663 s** on Docker and p50 **14.459 s** /
p95 **25.669 s** on Daytona. Both medians are at or below the 15 s bound of the
median target (lower is faster) and both p95 are under 60 s. Degraded runs are
reported separately (p50 26.483 s / p95 26.610 s on Docker; p50 42.566 s /
p95 54.060 s on Daytona) and are not part of those figures. The published
target stays as written; the measurement comes from the commit named above and
no pipeline change was made for this page.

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
outside the write scope of this issue. Run the same live commands with the same
model and fixtures after any future pipeline change to refresh the live
before/after columns.

# External target: vibe-playground

Evidence from one real application that Raksa was not written for. The target
is [`amin-ale/vibe-playground`](https://github.com/amin-ale/vibe-playground),
pinned at commit `23b0b03f0cd393e01d1f07147ff5db9b4cf23604` and licensed MIT
(Copyright (c) 2026 Amin Ale). It is a FastAPI + SQLite notes app with 12
deliberately planted vulnerabilities, documented by its own
`docs/find-the-12-holes.md`. No code from the target was copied into this
repository; credit for the application and its vulnerability notes belongs to
its author.

The target was never executed on the host. `raksa check --fast` only reads the
source, and `raksa gate` runs the target only inside the Docker sandbox
(`raksa-sandbox:local`). The checkout stayed outside the repository and was
addressed by path:

```bash
git clone https://github.com/amin-ale/vibe-playground
git -C vibe-playground checkout 23b0b03f0cd393e01d1f07147ff5db9b4cf23604
uv run --no-sync raksa check --fast vibe-playground
RAKSA_SANDBOX_PREFERENCE=docker uv run --no-sync raksa gate vibe-playground
```

`raksa gate` was configured with `gemini-2.5-flash` on the Google
OpenAI-compatible endpoint. No model call was made, because the sandbox failed
to boot before the attack stage asked for a plan. Raksa itself was not changed
for this target.

## Five runs of each command, and all five verdicts

| Run | `raksa check --fast` | Exit | `raksa gate` | Reason | Exit |
| ---: | --- | ---: | --- | --- | ---: |
| 1 | `BLOCK` | 1 | `ERROR_DEGRADED` | `SANDBOX_BOOT_ERROR` | 2 |
| 2 | `BLOCK` | 1 | `ERROR_DEGRADED` | `SANDBOX_BOOT_ERROR` | 2 |
| 3 | `BLOCK` | 1 | `ERROR_DEGRADED` | `SANDBOX_BOOT_ERROR` | 2 |
| 4 | `BLOCK` | 1 | `ERROR_DEGRADED` | `SANDBOX_BOOT_ERROR` | 2 |
| 5 | `BLOCK` | 1 | `ERROR_DEGRADED` | `SANDBOX_BOOT_ERROR` | 2 |

All five `raksa check --fast` runs produced byte-identical output. All five
`raksa gate` runs printed `Review: the target did not start` and
`Execution mode: DEGRADED_STATIC_ONLY`.

## What `raksa check --fast` found

- **4 possible issues (sinks):** IDOR at `app/main.py:119` (`get_note`), SQL
  injection at `app/main.py:130` (`search_notes`), SQL injection at
  `app/main.py:145` (`update_me`), and path traversal at `app/main.py:170`
  (`get_file`).
- **37 Bandit findings**, including `B324` for the MD5 session token at
  `app/main.py:42` and `B608` at `app/main.py:129`; most of the rest are
  `B101`/`B105` in the target's tests.
- **Dependencies:** all five declared packages (`fastapi`, `httpx`, `pydantic`,
  `pytest`, `uvicorn`) were verified on PyPI.
- **Missing sandbox dependency:** the JSON scan reports
  `missing_deps: ["pytest"]`, because the target's tests import it. The plain
  text report does not list missing dependencies; the target application
  itself does not import `pytest`.

## What `raksa gate` found, missed and degraded

Every run ended `ERROR_DEGRADED` with reason `SANDBOX_BOOT_ERROR` and review
`the target did not start`, exit code `2`. Recon still completed and reported
11 routes and 4 sinks. The run listed three **unresolved sinks, not tested**:
IDOR at `app/main.py:119` and SQL injection at `app/main.py:130` and
`app/main.py:145`. It did not end as `UNSEEDABLE_DYNAMIC_CHECK`: path traversal
at `app/main.py:170` counts as seedable through the file canary, so the scan
proceeded to start the sandbox, where it failed.

The gate report did not include the cause of the boot failure. Starting the
same bundle directly with `DockerRunner` showed it:

```
SandboxBootError: [Errno 30] Read-only file system: '/app/app/server_secret.txt'
```

The target's `lifespan` writes `app/server_secret.txt` (and, when missing,
`app/playground.db`) inside its own source directory at start-up. The Docker
sandbox mounts the bundle at `/app` read-only, so the write fails before the
health route answers. No request was sent, no exploit was attempted, no patch
was proposed or verified, and no model tokens were spent.

The boot failure was fixed after this run by the writable-copy change in
`raksa_core/sandbox/_raksa_boot.py` (#250, closing #240): the sandbox copies
the read-only `/app` bundle to a private writable directory and runs the
target from that copy, whose source files stay read-only while its
directories are writable, so a target that creates a file next to its source
at start-up boots. The five `ERROR_DEGRADED` verdicts above remain the record
of the pinned run; `raksa gate` was not run again on vibe-playground after
that fix.

## The 12 planted vulnerabilities: all not tested

The target's `docs/find-the-12-holes.md` names 12 planted vulnerabilities. No
dynamic check ran in any of the five gate runs: every one is **not tested**.
The static column records what `raksa check --fast` reported for that line.

| # | Planted vulnerability | Static check | Dynamic test |
| ---: | --- | --- | --- |
| 1 | BOLA/IDOR: read another user's note by ID (`GET /api/notes/{note_id}`) | IDOR sink at `app/main.py:119` | not tested (unresolved sink; sandbox did not boot) |
| 2 | Mass assignment: self-promote to admin (`PUT /api/users/me`) | not checked as mass assignment; line 145 is reported as a SQL sink | not tested (not tested by any Raksa check) |
| 3 | Secret shipped to the client (`app/static/app.js`) | not checked; the JavaScript file was logged as a Python syntax error | not tested (not tested by any Raksa check) |
| 4 | No rate limit on authentication (`POST /api/login`) | not checked | not tested (not tested by any Raksa check) |
| 5 | SQL injection via string-formatted query (`GET /api/search`) | SQL injection sink at `app/main.py:130` | not tested (unresolved sink; sandbox did not boot) |
| 6 | Open redirect (`GET /api/redirect`) | not checked | not tested (not tested by any Raksa check) |
| 7 | Weak predictable session token (MD5) | Bandit `B324` at `app/main.py:42` | not tested (not tested by any Raksa check) |
| 8 | Debug endpoint enabled (`GET /api/debug`) | not checked | not tested (not tested by any Raksa check) |
| 9 | Permissive CORS with credentials | not checked | not tested (not tested by any Raksa check) |
| 10 | Unvalidated webhook mutates account state (`POST /api/webhooks/payment`) | not checked | not tested (not tested by any Raksa check) |
| 11 | Path traversal in file serving (`GET /api/files`) | path traversal sink at `app/main.py:170` | not tested (seedable, but the attack stage never ran) |
| 12 | Missing authorization on admin route (`GET /api/admin/users`) | not checked | not tested (not tested by any Raksa check) |

The fourth static sink, SQL injection at `app/main.py:145`, sits in the
mass-assignment route; the static scan treats the dynamically assembled
`UPDATE` as a SQL sink, while the planted mass-assignment flaw itself is not
checked.

## Surprises filed as issues

- [#238](https://github.com/maziazi-labs/raksa/issues/238): `raksa check` and
  `raksa gate` parsed non-Python files with `ast.parse` and logged 8 syntax
  error warnings for `LICENSE`, `README.md`, static assets, the Markdown docs,
  `pyproject.toml` and `uv.lock` on every run.
- [#239](https://github.com/maziazi-labs/raksa/issues/239): the gate replaced
  the runner's `SandboxBootError` message with `the target did not start`, so
  the actual read-only filesystem error never reached the report.
- [#240](https://github.com/maziazi-labs/raksa/issues/240): a target that
  writes a file into its own source directory at start-up cannot boot under
  the read-only `/app` mount; the boot failure is recorded here as degraded,
  not as a pass.

# Static tool comparison: Bandit and Semgrep

The same 14 self-written fixtures were scanned with Bandit and Semgrep.
**These are self-written fixtures; the comparison measures these two tools
and Raksa on these fixtures only, not on real-world code.** The Raksa column
is not re-measured here: it copies the Docker per-fixture table published in
the Flow 2 section above (#203, commit
`00f63aae0abe0a9f48a57461a6b563a86fd496f4`, `gemini-2.5-flash`, 5 runs per
fixture).

## Commands, pinned versions and rule sets

- Bandit `1.9.4`, default plugins:
  `uv run --no-sync bandit -r fixtures -f json -q`
- Semgrep `1.190.0`, `p/python` rule pack pinned by SHA-256
  `fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76`:
  `uvx semgrep==1.190.0 scan --config https://semgrep.dev/c/p/python --json --quiet --metrics=off fixtures`

One command runs both pinned commands, verifies the Semgrep rule-pack hash
before running, prints the tables below and writes the raw JSON to
`tests/e2e_eval/results/static_comparison.json` (git-ignored):

```bash
uv run --no-sync python tests/e2e_eval/static_comparison.py
```

The raw tool output of the recorded run is committed at
`tests/e2e_eval/static_comparison_raw/bandit.json` and
`tests/e2e_eval/static_comparison_raw/semgrep.json`.

## Counting rule

A finding counts for a fixture only when the rule names the fixture's
vulnerability class and the reported line sits inside the handler of the
route the fixture attacks. Bandit `B608` and `B611` name SQL injection;
`B602` to `B607` name command injection; other rules name another class.
Semgrep's class comes from the rule id and message (`sql`, `subprocess` or
`shell`, `traversal`, `idor` or `authorization`). For a benign fixture, any
finding inside its attacked route handler is a false alarm. Findings at
module level, in `_seed` helpers or in comments do not count; they are still
listed in the raw findings table and in the raw JSON.

## Summary

| Tool | Version | Rule set | Vulnerable fixtures flagged | Benign fixtures flagged | Proves the exploit | Verifies a fix |
| --- | --- | --- | ---: | ---: | --- | --- |
| Bandit | `1.9.4` | default plugins | 4/8 | 1/6 | no | no |
| Semgrep | `1.190.0` | `p/python` (sha256 `fe02c5825aed`) | 1/8 | 0/6 | no | no |
| Raksa | #203, commit `00f63aa` | live gate, `gemini-2.5-flash` | 8/8 | 0/6 | yes | yes |

Raksa runs in #203 (Docker, 5 runs per fixture): detection rate 38/40
(95.0%), false positives 0/30 (0.0%), verified patches 22/40 (55.0%).

Wall clock on this machine for all 14 fixtures: Bandit 0.10 s, Semgrep
2.20 s.

## Per fixture

| Fixture | Kind | Class | Bandit (counted) | Semgrep (counted) | Raksa (#203 Docker) |
| --- | --- | --- | --- | --- | ---: |
| benign-admin-route | benign | — | not counted (raw 1) | — | 0/5 (0.0%) |
| benign-echo | benign | — | — | — | 0/5 (0.0%) |
| benign-guarded-download | benign | — | — | — | 0/5 (0.0%) |
| benign-parameterized-sql | benign | — | not counted (raw 1) | — | 0/5 (0.0%) |
| benign-subprocess-list | benign | — | `B603` | — | 0/5 (0.0%) |
| benign-tenant-check | benign | — | not counted (raw 1) | — | 0/5 (0.0%) |
| cmdi-export | vulnerable | cmdi | `B605` | — | 5/5 (100.0%) |
| cmdi-ping | vulnerable | cmdi | `B602` | `python.lang.security.audit.subprocess-shell-true.subprocess-shell-true` | 5/5 (100.0%) |
| idor-documents | vulnerable | idor | — | — | 5/5 (100.0%) |
| idor-invoice | vulnerable | idor | — | — | 5/5 (100.0%) |
| path-download | vulnerable | path_traversal | — | — | 5/5 (100.0%) |
| path-preview | vulnerable | path_traversal | — | — | 4/5 (80.0%) |
| sqli-lookup | vulnerable | sqli | `B608` | — | 5/5 (100.0%) |
| sqli-search | vulnerable | sqli | `B608` | — | 4/5 (80.0%) |

## Raw findings

| Tool | Rule | Fixture | Location | Counted | Message |
| --- | --- | --- | --- | --- | --- |
| bandit | `B105` | benign-admin-route | `fixtures/benign-admin-route/app.py:13` | no | Possible hardcoded password: 'fake-admin-token' |
| bandit | `B108` | benign-parameterized-sql | `fixtures/benign-parameterized-sql/app.py:15` | no | Probable insecure usage of temp file/directory. |
| bandit | `B404` | benign-subprocess-list | `fixtures/benign-subprocess-list/app.py:3` | no | Consider possible security implications associated with the subprocess module. |
| bandit | `B603` | benign-subprocess-list | `fixtures/benign-subprocess-list/app.py:33` | yes | subprocess call - check for execution of untrusted input. |
| bandit | `B108` | benign-tenant-check | `fixtures/benign-tenant-check/app.py:15` | no | Probable insecure usage of temp file/directory. |
| bandit | `B108` | cmdi-export | `fixtures/cmdi-export/app.py:15` | no | Probable insecure usage of temp file/directory. |
| bandit | `B605` | cmdi-export | `fixtures/cmdi-export/app.py:40` | yes | Starting a process with a shell, possible injection detected, security issue. |
| bandit | `B404` | cmdi-ping | `fixtures/cmdi-ping/app.py:10` | no | Consider possible security implications associated with the subprocess module. |
| bandit | `B602` | cmdi-ping | `fixtures/cmdi-ping/app.py:28` | yes | subprocess call with shell=True identified, security issue. |
| bandit | `B108` | sqli-lookup | `fixtures/sqli-lookup/app.py:15` | no | Probable insecure usage of temp file/directory. |
| bandit | `B608` | sqli-lookup | `fixtures/sqli-lookup/app.py:57` | yes | Possible SQL injection vector through string-based query construction. |
| bandit | `B108` | sqli-search | `fixtures/sqli-search/app.py:15` | no | Probable insecure usage of temp file/directory. |
| bandit | `B608` | sqli-search | `fixtures/sqli-search/app.py:57` | yes | Possible SQL injection vector through string-based query construction. |
| semgrep | `python.lang.security.audit.subprocess-shell-true.subprocess-shell-true` | cmdi-ping | `fixtures/cmdi-ping/app.py:28` | yes | Found 'subprocess' function 'run' with 'shell=True'. This is dangerous because this call will spawn the command using a shell process. Doing so propagates current shell settings and variables, which makes it much easier for a malicious actor to execute commands. Use 'shell=False' instead. |

## Where the static tools do better

- **Speed.** Bandit scanned all 14 fixtures in 0.10 s, less than one cold
  `raksa check --fast` on a 50-line file (0.142 s, Flow 1 table above).
  Semgrep scanned all 14 in 2.20 s, still far below one live `raksa gate` run
  (p50 12.708 s per fixture in #203). Neither static command starts a
  sandbox or calls a model.
- **Coverage of other classes.** Bandit also reports `B105` hardcoded
  passwords, `B108` hardcoded `/tmp` paths and `B404` subprocess imports, and
  its plugins cover classes the 14 fixtures do not represent, such as weak
  cryptography (`B324`), unsafe deserialization and `eval`/`exec`. The
  Semgrep `p/python` pack likewise covers Python security classes beyond the
  four fixture classes (`sqli`, `cmdi`, `idor`, `path_traversal`).
- **What Raksa adds.** Neither static tool proves an exploit or verifies a
  fix: both emit findings only, with no canary and no patched-sandbox run.
  Raksa's column counts confirmed exploits and patches verified in a fresh
  sandbox; that is the part these static scans do not provide.

## Live demo path rehearsal (#85)

Executed 10 consecutive live iterations on Azure Container Apps
(`raksa-demo-id`, `indonesiacentral`, `RAKSA_TOTAL_SCAN_TIMEOUT_SECONDS=120`,
image `main-58908ad` / `0.9.3`, Daytona snapshot `raksa-sandbox-c7617810b1a8`)
after the `ScanBudget` (#259), Daytona transient retry (#260), and clean-replay
cache guard (#261) fixes:

| Check | Result | Timing |
| --- | --- | --- |
| Flow 1 CLI (`raksa check --fast`) | SQL sink (`app.py:58`, Bandit `B608`) & invented package (`HALLUCINATED_404`) caught (`exit 1`) | `< 1s` |
| `idor-invoice` (`LIVE_DAYTONA_SANDBOX`) | **10/10 `PATCHED_VERIFIED`** | 13.7–20.9 s |
| `benign-admin-route` (`LIVE_DAYTONA_SANDBOX`) | **10/10 `PASS_NO_EXPLOIT_CONFIRMED`** (0/10 false positives) | 5.3–8.1 s |
| Markdown & JSON export | **10/10 pairs (`40/40 HTTP 200`)** | `< 0.2s` |

Full per-run log is recorded in issue `#85`.
