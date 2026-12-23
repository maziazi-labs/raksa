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
