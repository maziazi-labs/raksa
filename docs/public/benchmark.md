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

<!-- e2e-eval:start -->
## Live results

Both sandboxes ran the same 14 fixtures 5 times on commit
`00f63aae0abe0a9f48a57461a6b563a86fd496f4` with `gemini-2.5-flash` on
2026-12-29 (UTC).

### Docker sandbox

The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real language model and a real sandbox, 5 times per fixture.

- **Model:** `gemini-2.5-flash`
- **Date:** 2026-12-29 (UTC)
- **Commit:** `00f63aae0abe0a9f48a57461a6b563a86fd496f4`
- **Runs per fixture:** 5
- **Cost limit:** $5.00 USD (spent $0.116112; stopped at the limit: no)
- **Sandbox:** `DEGRADED_STATIC_ONLY`, `LIVE_DOCKER_SANDBOX`
- **Models that answered:** `gemini-2.5-flash`
- **Raw results:** `tests/e2e_eval/results/docker/live_eval.json` (local, git-ignored; attach it to the pull request)

> **These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code.**

### Summary

| Measure | Value |
| --- | ---: |
| Runs | 70 |
| Completed runs | 66 |
| Degraded runs | 4 |
| Detection rate (vulnerable fixtures) | 38/40 (95.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 22/40 (55.0%) |
| Latency p50, completed runs (s) | 12.708 |
| Latency p95, completed runs (s) | 23.663 |
| Latency p50, degraded runs (s) | 26.483 |
| Latency p95, degraded runs (s) | 26.610 |
| Input tokens per run (mean) | 2935.1 |
| Output tokens per run (mean) | 311.3 |
| Tokens per run (mean) | 3246.4 |
| Cost per run (mean, USD) | $0.001659 |
| Cost total (USD) | $0.116112 |
| Runs that missed the expected verdict | 20/70 |

### Per fixture

| Fixture | Kind | Expected | Runs | Completed | Degraded | Detected | False positives | Patches verified | p50 completed (s) | p95 completed (s) | p50 degraded (s) | p95 degraded (s) | Input tokens | Output tokens | Cost (USD) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign-admin-route | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 6.120 | 13.608 | n/a | n/a | 10305 | 268 | $0.003762 |
| benign-echo | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 4 | 1 | — | 0/5 (0.0%) | — | 6.229 | 8.526 | 26.610 | 26.610 | 6370 | 210 | $0.002436 |
| benign-guarded-download | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 4 | 1 | — | 0/5 (0.0%) | — | 9.855 | 16.009 | 26.357 | 26.357 | 15122 | 1825 | $0.009099 |
| benign-parameterized-sql | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.484 | 14.623 | n/a | n/a | 9383 | 266 | $0.003480 |
| benign-subprocess-list | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.293 | 12.470 | n/a | n/a | 7927 | 566 | $0.003793 |
| benign-tenant-check | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.266 | 10.825 | n/a | n/a | 9399 | 573 | $0.004252 |
| cmdi-export | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 3/5 (60.0%) | 13.763 | 15.387 | n/a | n/a | 16908 | 1750 | $0.009447 |
| cmdi-ping | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 14.045 | 26.156 | n/a | n/a | 18164 | 2443 | $0.011557 |
| idor-documents | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 3/5 (60.0%) | 15.212 | 32.906 | n/a | n/a | 22192 | 2540 | $0.013008 |
| idor-invoice | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 2/5 (40.0%) | 16.554 | 24.090 | n/a | n/a | 16815 | 1628 | $0.009115 |
| path-download | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 4/5 (80.0%) | 13.071 | 21.230 | n/a | n/a | 18143 | 2214 | $0.010978 |
| path-preview | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 2/5 (40.0%) | 17.619 | 22.932 | 26.315 | 26.315 | 22357 | 3498 | $0.015452 |
| sqli-lookup | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 3/5 (60.0%) | 11.861 | 21.099 | n/a | n/a | 20919 | 2851 | $0.013403 |
| sqli-search | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 1/5 (20.0%) | 13.620 | 18.744 | 26.608 | 26.608 | 11452 | 1158 | $0.006331 |

### Failures and deviations

Every run that did not return the verdict `fixture.yaml` declares, including degraded runs.

| Fixture | Run | Expected | Verdict | Status | Detail |
| --- | ---: | --- | --- | --- | --- |
| benign-guarded-download | 1 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-export | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-preview | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| sqli-lookup | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 22 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| sqli-search | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-export | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the remediation stage used its share of the time |
| cmdi-ping | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 3 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-documents | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-invoice | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-preview | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 1 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| benign-echo | 3 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| path-download | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| sqli-search | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 7 exploit request(s) captured a canary before the scan failed: the remediation stage used its share of the time |
| idor-invoice | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-preview | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): no patch passed verification after 2 attempt(s); the diff is unverified: failed check: exploit request 0 made the application answer with status 500; request: GET /preview/....//private/secret.txt; expected: status < 500 and no captured canary; actual: status 500 |
| sqli-search | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 7 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-documents | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-invoice | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the remediation stage used its share of the time |
| sqli-lookup | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 35 exploit request(s) captured a canary before the scan failed: the language model provider failed |
| sqli-search | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 7 exploit request(s) captured a canary before the scan failed: the language model provider failed |

### Daytona sandbox

The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real language model and a real sandbox, 5 times per fixture.

- **Model:** `gemini-2.5-flash`
- **Date:** 2026-12-29 (UTC)
- **Commit:** `00f63aae0abe0a9f48a57461a6b563a86fd496f4`
- **Runs per fixture:** 5
- **Cost limit:** $5.00 USD (spent $0.101727; stopped at the limit: no)
- **Sandbox:** `DEGRADED_STATIC_ONLY`, `LIVE_DAYTONA_SANDBOX`
- **Models that answered:** `gemini-2.5-flash`
- **Raw results:** `tests/e2e_eval/results/daytona/live_eval.json` (local, git-ignored; attach it to the pull request)

> **These are 14 self-written fixtures. Fourteen self-written fixtures do not support a general detection rate: the table measures Raksa on these fixtures only, not on real-world code.**

### Summary

| Measure | Value |
| --- | ---: |
| Runs | 70 |
| Completed runs | 58 |
| Degraded runs | 12 |
| Detection rate (vulnerable fixtures) | 34/40 (85.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 9/40 (22.5%) |
| Latency p50, completed runs (s) | 14.459 |
| Latency p95, completed runs (s) | 25.669 |
| Latency p50, degraded runs (s) | 42.566 |
| Latency p95, degraded runs (s) | 54.060 |
| Input tokens per run (mean) | 2600.1 |
| Output tokens per run (mean) | 269.3 |
| Tokens per run (mean) | 2869.4 |
| Cost per run (mean, USD) | $0.001453 |
| Cost total (USD) | $0.101727 |
| Runs that missed the expected verdict | 37/70 |

### Per fixture

| Fixture | Kind | Expected | Runs | Completed | Degraded | Detected | False positives | Patches verified | p50 completed (s) | p95 completed (s) | p50 degraded (s) | p95 degraded (s) | Input tokens | Output tokens | Cost (USD) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign-admin-route | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 3 | 2 | — | 0/5 (0.0%) | — | 6.332 | 14.002 | 22.690 | 36.897 | 6165 | 315 | $0.002637 |
| benign-echo | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 4 | 1 | — | 0/5 (0.0%) | — | 6.123 | 7.886 | 49.230 | 49.230 | 6388 | 220 | $0.002466 |
| benign-guarded-download | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 3 | 2 | — | 0/5 (0.0%) | — | 8.335 | 9.155 | 53.367 | 54.256 | 11364 | 1046 | $0.006024 |
| benign-parameterized-sql | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 4 | 1 | — | 0/5 (0.0%) | — | 7.537 | 11.405 | 42.494 | 42.494 | 9386 | 340 | $0.003666 |
| benign-subprocess-list | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.448 | 12.151 | n/a | n/a | 7906 | 606 | $0.003887 |
| benign-tenant-check | benign | `PASS_NO_EXPLOIT_CONFIRMED` | 5 | 5 | 0 | — | 0/5 (0.0%) | — | 7.486 | 9.868 | n/a | n/a | 9405 | 509 | $0.004094 |
| cmdi-export | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 1/5 (20.0%) | 16.914 | 34.044 | n/a | n/a | 19070 | 2121 | $0.011024 |
| cmdi-ping | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 1/5 (20.0%) | 16.227 | 30.971 | n/a | n/a | 16127 | 1890 | $0.009563 |
| idor-documents | vulnerable | `PATCHED_VERIFIED` | 5 | 3 | 2 | 3/5 (60.0%) | — | 0/5 (0.0%) | 16.293 | 19.986 | 46.257 | 53.062 | 13287 | 1805 | $0.008499 |
| idor-invoice | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 1/5 (20.0%) | 19.586 | 21.583 | n/a | n/a | 20824 | 2443 | $0.012355 |
| path-download | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 1/5 (20.0%) | 16.212 | 18.258 | 42.638 | 42.638 | 16242 | 1866 | $0.009538 |
| path-preview | vulnerable | `PATCHED_VERIFIED` | 5 | 5 | 0 | 5/5 (100.0%) | — | 1/5 (20.0%) | 14.092 | 29.792 | n/a | n/a | 14357 | 1528 | $0.008127 |
| sqli-lookup | vulnerable | `PATCHED_VERIFIED` | 5 | 4 | 1 | 4/5 (80.0%) | — | 1/5 (20.0%) | 17.156 | 23.501 | 5.588 | 5.588 | 19544 | 2796 | $0.012853 |
| sqli-search | vulnerable | `PATCHED_VERIFIED` | 5 | 3 | 2 | 3/5 (60.0%) | — | 3/5 (60.0%) | 14.489 | 15.467 | 24.738 | 41.227 | 11942 | 1365 | $0.006995 |

### Failures and deviations

Every run that did not return the verdict `fixture.yaml` declares, including degraded runs.

| Fixture | Run | Expected | Verdict | Status | Detail |
| --- | ---: | --- | --- | --- | --- |
| benign-echo | 1 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SANDBOX_UNAVAILABLE |
| benign-guarded-download | 1 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SANDBOX_UNAVAILABLE |
| cmdi-export | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| cmdi-ping | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 3 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-documents | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-invoice | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-download | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| path-preview | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 1 exploit request(s) captured a canary before the scan failed: the remediation stage used its share of the time |
| sqli-lookup | 1 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 42 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| sqli-search | 1 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| benign-admin-route | 2 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SANDBOX_UNAVAILABLE |
| benign-parameterized-sql | 2 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SCAN_TIMEOUT |
| cmdi-export | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-documents | 2 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SANDBOX_UNAVAILABLE |
| idor-invoice | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-download | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-preview | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 1 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| sqli-lookup | 2 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 7 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| cmdi-export | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| cmdi-ping | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 3 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-documents | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-invoice | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-download | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-preview | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 1 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| sqli-lookup | 3 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 7 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| benign-guarded-download | 4 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): SANDBOX_BOOT_ERROR |
| cmdi-ping | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 3 exploit request(s) captured a canary before the scan failed: the remediation stage used its share of the time |
| idor-documents | 4 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): SANDBOX_UNAVAILABLE |
| idor-invoice | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-download | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| path-preview | 4 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 1 exploit request(s) captured a canary before the scan failed: the language model provider failed |
| sqli-lookup | 4 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |
| sqli-search | 4 | `PATCHED_VERIFIED` | `ERROR_DEGRADED` | COMPLETED | expected PATCHED_VERIFIED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |
| benign-admin-route | 5 | `PASS_NO_EXPLOIT_CONFIRMED` | `ERROR_DEGRADED` | COMPLETED | expected PASS_NO_EXPLOIT_CONFIRMED, got ERROR_DEGRADED (COMPLETED): LLM_PROVIDER_ERROR |
| cmdi-export | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 4 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| cmdi-ping | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 3 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
| idor-documents | 5 | `PATCHED_VERIFIED` | `NEEDS_HUMAN_REVIEW` | COMPLETED | expected PATCHED_VERIFIED, got NEEDS_HUMAN_REVIEW (COMPLETED): 2 exploit request(s) captured a canary before the scan failed: the verification stage used its share of the time |
<!-- e2e-eval:end -->

## Before and after

| Measure | Before (Docker, `3065f36`) | After Docker (`00f63aa`) | After Daytona (`00f63aa`) |
| --- | ---: | ---: | ---: |
| Runs | 70 | 70 | 70 |
| Completed runs | not reported | 66 | 58 |
| Degraded runs | 28 | 4 | 12 |
| Detection rate (vulnerable fixtures) | 23/40 (57.5%) | 38/40 (95.0%) | 34/40 (85.0%) |
| False positives (benign fixtures) | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Verified patches (vulnerable fixtures) | 11/40 (27.5%) | 22/40 (55.0%) | 9/40 (22.5%) |
| Latency p50, completed runs (s) | not reported | 12.708 | 14.459 |
| Latency p95, completed runs (s) | not reported | 23.663 | 25.669 |
| Latency p50, degraded runs (s) | not reported | 26.483 | 42.566 |
| Latency p95, degraded runs (s) | not reported | 26.610 | 54.060 |
| Latency p50 all runs, old mixed metric (s) | 14.153 | 12.916 | 14.766 |
| Latency p95 all runs, old mixed metric (s) | 25.376 | 26.495 | 46.453 |
| Input tokens per run (mean) | 1938.1 | 2935.1 | 2600.1 |
| Output tokens per run (mean) | 221.5 | 311.3 | 269.3 |
| Tokens per run (mean) | 2159.6 | 3246.4 | 2869.4 |
| Cost per run (mean, USD) | $0.001135 | $0.001659 | $0.001453 |
| Cost total (USD) | $0.079460 | $0.116112 | $0.101727 |
| Runs that missed the expected verdict | 46/70 | 20/70 | 37/70 |

The Before column is the Docker-only measurement published in #197. Its 28
degraded runs were all `SCAN_TIMEOUT`; the mixed 14.153 s / 25.376 s summary
lines are kept for comparison only and are retired in favour of the separate
completed and degraded rows. The Before `46/70` also counted verified patches
on `path-download` and `path-preview` as misses under the old expected label;
the label decision is explained above.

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
