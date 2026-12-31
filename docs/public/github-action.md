# Raksa as a GitHub Action

`.github/workflows/raksa.yml` is a reusable workflow. Another repository adds the
gate with one job and gets the report in the job summary and as an artifact.

## Quick start

Add this job to `.github/workflows/ci.yml` of your repository:

```yaml
name: Security gate

on: [pull_request]

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

permissions:
  contents: read

jobs:
  raksa:
    uses: maziazi-labs/raksa/.github/workflows/raksa.yml@main
    with:
      path: .
    secrets:
      RAKSA_LLM_API_KEY: ${{ secrets.RAKSA_LLM_API_KEY }}
      RAKSA_LLM_MODEL: ${{ secrets.RAKSA_LLM_MODEL }}
      RAKSA_LLM_BASE_URL: ${{ secrets.RAKSA_LLM_BASE_URL }}
      DAYTONA_API_KEY: ${{ secrets.DAYTONA_API_KEY }}
```

Use `on: [pull_request]`, never `pull_request_target`. Never write
`secrets: inherit`: every secret is declared by name. `RAKSA_LLM_API_KEY` and
`RAKSA_LLM_MODEL` are optional: when they are missing (as they are on fork pull
requests) the workflow follows `on-missing-secrets`. `RAKSA_LLM_BASE_URL`,
`RAKSA_FALLBACK_MODEL` and `DAYTONA_API_KEY` are optional.

`@main` is the ref used while the gate is unreleased: `raksa gate` first exists
on `main` after v0.5.0. Replace `@main` with a release tag once a release includes
it, and pass that same ref to `version` if you want the installed package to match
the workflow.

`DAYTONA_API_KEY` is optional: without it the gate uses the Docker sandbox of the
`ubuntu-24.04` runner, which needs the Docker daemon that this runner has.

## Inputs

| Input | Type | Default | Meaning |
| --- | --- | --- | --- |
| `path` | string | `.` | FastAPI file or directory to scan, relative to the repository root. |
| `version` | string | empty | Ref of `maziazi-labs/raksa` to install. Empty uses the ref the workflow was called from. |
| `fail-open` | boolean | `false` | Exit 0 when the run is degraded (exit code 2) instead of failing the check. |
| `on-missing-secrets` | string | `static-only` | When LLM secrets are unavailable: `static-only` runs Flow 1 (`raksa check`); `fail` exits `2`. Any other value is rejected with exit `2`. |

## Secrets

| Secret | Required | Meaning |
| --- | --- | --- |
| `RAKSA_LLM_API_KEY` | no | API key of the OpenAI-compatible language model provider. Missing selects Flow 1. |
| `RAKSA_LLM_MODEL` | no | Model name at the provider. Missing selects Flow 1. |
| `RAKSA_LLM_BASE_URL` | no | Base URL of the provider. Empty uses `https://openrouter.ai/api/v1`. |
| `RAKSA_FALLBACK_MODEL` | no | Model tried when the first one keeps failing. |
| `DAYTONA_API_KEY` | no | Daytona key for the cloud sandbox. Empty falls back to the Docker sandbox of the runner. |

## What the run does

1. Checks out the repository with `persist-credentials: false`, so `path` exists
   and the checkout token cannot be pushed with.
2. Installs `raksa[gate,api]` from `maziazi-labs/raksa` at the resolved ref.
   `gate` brings the model client and the sandbox SDKs; `api` brings `fastapi`
   and `uvicorn`, which `raksa_core.errors` imports through `_raksa_boot`.
3. Checks whether `RAKSA_LLM_API_KEY` and `RAKSA_LLM_MODEL` are both present and
   validates `on-missing-secrets`.
4. With LLM secrets (Flow 2): builds the sandbox image `raksa-sandbox:local` from
   `raksa_core/sandbox/docker.Dockerfile`, inside the installed package, then
   runs `raksa gate --report <file> -- <path>`, adding `--fail-open` when the
   input asks for it.
5. Without LLM secrets (Flow 1): skips the sandbox image and runs
   `raksa check <path>`, writing the output to the report file and failing on
   non-zero exit (`1` for high-confidence findings, `2` for degraded checks,
   unless `fail-open: true` turns only `2` into `0` with a warning). It also
   writes to the job summary that Flow 2 dynamic exploit/IDOR checks were
   skipped because LLM secrets are unavailable on fork PRs.
6. Uploads the report as the `raksa-report` artifact and appends it to the job
   summary, whether the gate passed or failed.
7. Fails the job when the gate exits non-zero.

The job needs `permissions: contents: read` and nothing else. The workflow
declares `permissions: {}` at the top level and `contents: read` on the job. It
does not post pull-request comments.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | `PASS_NO_EXPLOIT_CONFIRMED`: no exploit was confirmed in this run. |
| `1` | `BLOCKED_EXPLOIT_CONFIRMED`, `PATCHED_VERIFIED` (until you apply the patch) or `NEEDS_HUMAN_REVIEW`: the check fails. |
| `2` | `ERROR_DEGRADED`: the live checks did not run. The check fails unless `fail-open: true`. Also used when `on-missing-secrets: fail` and LLM secrets are absent. |

A pass only says that this run found no working exploit. It does not prove that
the code is secure.

## Verdict badges

`raksa gate` prints a colour and action word before the verdict headline so the
result does not rely on colour alone:

| Verdict | Exit | Badge |
| --- | --- | --- |
| `PASS_NO_EXPLOIT_CONFIRMED` | `0` | Green — Pass |
| `PATCHED_VERIFIED` | `1` | Amber — Action Required — Blocked (exit 1) — Verified Patch Ready to Apply |
| `BLOCKED_EXPLOIT_CONFIRMED` | `1` | Red — Blocked — Exploit Confirmed |
| `NEEDS_HUMAN_REVIEW` | `1` | Amber — Action Required — Needs Human Review |
| `ERROR_DEGRADED` | `2` | Orange — Degraded — Checks Did Not Finish |

Green is reserved for `PASS_NO_EXPLOIT_CONFIRMED`. A verified patch is still
blocked until a human applies it.

## Pull requests from forks

A pull request from a fork gets no secrets: GitHub does not pass repository
secrets to workflows triggered by `pull_request` from a fork, and this workflow
deliberately never uses `pull_request_target` to get them. When
`RAKSA_LLM_API_KEY` or `RAKSA_LLM_MODEL` is missing:

| `on-missing-secrets` | Behaviour |
| --- | --- |
| `static-only` (default) | Skips Flow 2 and the sandbox image. Runs Flow 1 `raksa check`, writes the report, and fails on high-confidence static findings. The job summary states that Flow 2 dynamic exploit/IDOR checks were skipped because LLM secrets are unavailable on fork PRs. |
| `fail` | Exits `2` without running either flow, so a fork pull request cannot merge until the gate can run. |

`fail-open` only affects a degraded run (exit `2`). A confirmed exploit or an
unverified patch still exits `1`. Choose `on-missing-secrets: static-only` when a
fork pull request may merge on static checks alone; choose `fail` where every
merge must have the full dynamic gate.

## Example runs

The test repository
[maziazi-labs/raksa-action-test](https://github.com/maziazi-labs/raksa-action-test)
calls the workflow from a pull request:

- A vulnerable pull request turns the check red:
  [run 51778892340](https://github.com/maziazi-labs/raksa-action-test/actions/runs/51778892340)
  (`PATCHED_VERIFIED`, exit code `1`).
- A benign pull request turns the check green:
  [run 51778635066](https://github.com/maziazi-labs/raksa-action-test/actions/runs/51778635066)
  (`PASS_NO_EXPLOIT_CONFIRMED`, exit code `0`).

## Troubleshooting

- **`LLM_PROVIDER_ERROR`**: `RAKSA_LLM_API_KEY`, `RAKSA_LLM_MODEL` or `RAKSA_LLM_BASE_URL` is missing or wrong, or the provider failed. On a fork pull request this is expected.
- **`SANDBOX_UNAVAILABLE`**: neither Daytona nor Docker could start a sandbox. Check `DAYTONA_API_KEY` or that the runner has a Docker daemon.
- **`NO_BASELINE_SMOKE_TESTS`**: the project has no `raksa.yaml` with `smoke_requests` that answer 2xx twice, and the model proposed no stable benign request. Add `smoke_requests` to `raksa.yaml`, the way the fixtures do.
