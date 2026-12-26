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

| Lines | Cold p50 (s) | Cold p95 (s) | Warm p50 (s) | Warm p95 (s) |
| ---: | ---: | ---: | ---: | ---: |
| 50 | 0.165 | 0.171 | 0.004 | 0.004 |
| 500 | 0.185 | 0.196 | 0.023 | 0.028 |
| 2000 | 0.251 | 0.279 | 0.082 | 0.094 |

All cold p95 values are below 0.3 s, well inside the two-second budget. The
warm numbers show that the check itself scales roughly linearly with file
size; the cold numbers are dominated by interpreter start-up and imports. A
single cold `uv run --no-sync raksa version` on the same machine measured
0.165 s (one-off measurement, subject to noise) for a command that does no
check at all, matching the cold 50-line p50 of 0.165 s.

## Regression guard

`tests/unit/test_flow1_speed.py` is also a pytest file. It asserts generous
ceilings so a large regression fails while ordinary machine noise does not:

- warm in-process check, 50 / 500 / 2,000 lines: median of 5 runs `< 2.0 s`;
- cold subprocess check, 50 and 2,000 lines: one run `< 3.0 s`.

Run the guard with:

```bash
uv run pytest tests/unit/test_flow1_speed.py
```

## Start-up as a follow-up

Start-up dominates the cold 50-line run, so importing the heavy recon modules
lazily inside the `check` command would lower the smallest-file latency. That
change is outside the write scope of this issue (it touches
`raksa_cli/main.py`); the owner chose to publish the measurement and track
lazy imports in [#126](https://github.com/maziazi-labs/raksa/issues/126). The
two-second claim holds without it.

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
`tests/e2e_eval/results/live_eval.md`, and replaces the block between
`<!-- e2e-eval:start -->` and `<!-- e2e-eval:end -->` below with that report.
It prints the report too.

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

<!-- e2e-eval:start -->
No live run has been recorded on this commit yet. The evaluation replaces this
block with the measured table when it runs.
<!-- e2e-eval:end -->
