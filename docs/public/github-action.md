# Raksa as a GitHub Action

`.github/workflows/raksa.yml` is a reusable workflow. Another repository adds the
gate with one job and gets the report in the job summary and as an artifact.

## Quick start

Add this job to `.github/workflows/ci.yml` of your repository:

```yaml
name: Security gate

on:
  pull_request:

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

`RAKSA_LLM_API_KEY` and `RAKSA_LLM_MODEL` are required. `RAKSA_LLM_BASE_URL`,
`RAKSA_FALLBACK_MODEL` and `DAYTONA_API_KEY` are optional. Do not write
`secrets: inherit`: every secret is declared by name. Never call the workflow
from a `pull_request_target` trigger.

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

## Secrets

| Secret | Required | Meaning |
| --- | --- | --- |
| `RAKSA_LLM_API_KEY` | yes | API key of the OpenAI-compatible language model provider. |
| `RAKSA_LLM_MODEL` | yes | Model name at the provider. |
| `RAKSA_LLM_BASE_URL` | no | Base URL of the provider. Empty uses `https://openrouter.ai/api/v1`. |
| `RAKSA_FALLBACK_MODEL` | no | Model tried when the first one keeps failing. |
| `DAYTONA_API_KEY` | no | Daytona key for the cloud sandbox. Empty falls back to the Docker sandbox of the runner. |

## What the run does

1. Checks out the repository with `fetch-depth: 0`, so `--git-diff` history exists.
2. Installs `raksa[gate,api]` from `maziazi-labs/raksa` at the resolved ref.
   `gate` brings the model client and the sandbox SDKs; `api` brings `fastapi`
   and `uvicorn`, which `raksa_core.errors` imports through `_raksa_boot`.
3. Builds the sandbox image `raksa-sandbox:local` from
   `raksa_core/sandbox/docker.Dockerfile`, inside the installed package.
4. Runs `raksa gate --report <file> -- <path>`, adding `--fail-open` when the
   input asks for it.
5. Uploads the report as the `raksa-report` artifact and appends it to the job
   summary, whether the gate passed or failed.
6. Fails the job when the gate exits non-zero.

The job needs `permissions: contents: read` and nothing else. The workflow
declares `permissions: {}` at the top level and `contents: read` on the job.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | `PASS_NO_EXPLOIT_CONFIRMED`: no exploit was confirmed in this run. |
| `1` | `BLOCKED_EXPLOIT_CONFIRMED`, `PATCHED_VERIFIED` (until you apply the patch) or `NEEDS_HUMAN_REVIEW`: the check fails. |
| `2` | `ERROR_DEGRADED`: the live checks did not run. The check fails unless `fail-open: true`. |

A pass only says that this run found no working exploit. It does not prove that
the code is secure.

## Pull requests from forks

A pull request from a fork gets no secrets: GitHub does not pass repository
secrets to workflows triggered by `pull_request` from a fork, and this workflow
deliberately never uses `pull_request_target` to get them. Without
`RAKSA_LLM_API_KEY` the live checks cannot run, so the gate ends as
`ERROR_DEGRADED` with `LLM_PROVIDER_ERROR` and exits `2`.

| Goal | Setting |
| --- | --- |
| Fork pull requests must not merge until the gate can run | leave `fail-open: false` (the default). The check is red with exit `2`. |
| Fork pull requests should not be blocked by a gate that could not run | set `fail-open: true`. The check is green with exit `0` and prints a visible `WARNING: ... NOT a pass.` line. |

`fail-open` only affects a degraded run. A confirmed exploit or an unverified patch still exits `1`. Choose `fail-open: true` only when a missing gate is acceptable for that workflow, for example on a public repository that receives fork pull requests; keep it `false` where every merge must be gated.

## Example runs

The test repository
[maziazi-labs/raksa-action-test](https://github.com/maziazi-labs/raksa-action-test)
calls the workflow from a pull request:

- A vulnerable pull request turns the check red:
  [run 51777161592](https://github.com/maziazi-labs/raksa-action-test/actions/runs/51777161592)
  (`PATCHED_VERIFIED`, exit code `1`).
- A benign pull request turns the check green:
  [run 51777168490](https://github.com/maziazi-labs/raksa-action-test/actions/runs/51777168490)
  (`PASS_NO_EXPLOIT_CONFIRMED`, exit code `0`).

## Troubleshooting

- **`LLM_PROVIDER_ERROR`**: `RAKSA_LLM_API_KEY`, `RAKSA_LLM_MODEL` or `RAKSA_LLM_BASE_URL` is missing or wrong, or the provider failed. On a fork pull request this is expected.
- **`SANDBOX_UNAVAILABLE`**: neither Daytona nor Docker could start a sandbox. Check `DAYTONA_API_KEY` or that the runner has a Docker daemon.
- **`NO_BASELINE_SMOKE_TESTS`**: the project has no `raksa.yaml` with `smoke_requests` that answer 2xx twice, and the model proposed no stable benign request. Add `smoke_requests` to `raksa.yaml`, the way the fixtures do.
