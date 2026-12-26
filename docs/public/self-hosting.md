# Self-hosting Raksa

Raksa runs without the hosted demo. `raksa gate` is the command of every
setup below, and every setup needs only the repository and its two local
prerequisites: `uv` and Docker.

```bash
git clone https://github.com/maziazi-labs/raksa.git
cd raksa
uv sync --locked --all-extras
```

`--all-extras` installs the `gate` extra (the sandbox SDK and the LLM client)
and the `api` extra (the REST API and dashboard). Run every command in this
guide from the repository root, after `uv sync`.

| Setup | LLM | Sandbox | Needs a key |
| --- | --- | --- | --- |
| [Docker only](#setup-1-docker-only) | any OpenAI-compatible endpoint | local Docker | LLM only |
| [Local LLM with Ollama](#setup-2-local-llm-with-ollama) | Ollama on the same machine | local Docker | none |
| [OpenRouter with Daytona](#setup-3-openrouter-with-daytona) | OpenRouter | Daytona cloud | OpenRouter and Daytona |

The sandbox runs the scanned app; the LLM proposes attacks and patches.
Raksa never uses the LLM to decide a verdict.

## Setup 1: Docker only

The Docker runner is the self-hosted sandbox. It needs a Docker daemon and
the image built from `raksa_core/sandbox/docker.Dockerfile`, which installs
the packages of `raksa_core/sandbox/requirements.txt`, the allowlist the
scanner compares imports against.

### Build the sandbox image

```bash
docker build -f raksa_core/sandbox/docker.Dockerfile -t raksa-sandbox:local raksa_core/sandbox
```

The image tag `raksa-sandbox:local` is `DEFAULT_IMAGE` in
`raksa_core/sandbox/docker_runner.py`. The runner never builds an image: a
missing one makes the run end as `ERROR_DEGRADED` with `SANDBOX_UNAVAILABLE`
(the runner raises `the image 'raksa-sandbox:local' is not on this machine;
build it with ...`, which names the `docker build` command above).

The image holds no target code and no canary value. Every sandbox mounts the
target read-only at `/app` and plants its own random canaries at start.

### Configure a model

`raksa gate` needs an OpenAI-compatible chat endpoint. Set these variables in
`.env` (copy `.env.example`) or in the shell:

| Variable | Meaning | Default |
| --- | --- | --- |
| `RAKSA_LLM_BASE_URL` | Base URL of the OpenAI-compatible API | `https://openrouter.ai/api/v1` |
| `RAKSA_LLM_API_KEY` | API key; an empty key degrades the run to `LLM_PROVIDER_ERROR` | empty |
| `RAKSA_LLM_MODEL` | Primary model name | empty |
| `RAKSA_FALLBACK_MODEL` | Model tried after the primary fails | empty |

With an OpenRouter key, for example:

```bash
RAKSA_LLM_BASE_URL=https://openrouter.ai/api/v1
RAKSA_LLM_API_KEY=<your key>
RAKSA_LLM_MODEL=<a model id OpenRouter lists>
```

With Ollama on the same machine, see
[Setup 2](#setup-2-local-llm-with-ollama).

### Select the Docker runner

`raksa gate` picks its runners in this order (`raksa_core/sandbox/selection.py`):
Daytona when `DAYTONA_API_KEY` is set, then Docker when the daemon answers.
Force local Docker only with:

```bash
RAKSA_SANDBOX_PREFERENCE=docker
```

The two other values are `auto` (the default) and `daytona`.
`RAKSA_PUBLIC_DEMO=true` also removes Docker from the candidates. A process
with `RAKSA_PUBLIC_DEMO=true` and `RAKSA_SANDBOX_PREFERENCE=docker` refuses to
start: the settings raise a validation error and `raksa gate` prints
`internal error (ValidationError)` and exits with code `2`.

### Run the gate

```bash
uv run raksa gate fixtures/idor-invoice
```

The exit code is `0` for a pass, `1` for a finding or a patch to review, and
`2` for a degraded run, as documented in the [README](../../README.md).
`--no-patch` stops after a confirmed exploit, `--json` prints the response as
JSON, `--report <path>` writes a Markdown or JSON report, `--fail-open` turns
a degraded run into exit code `0` with a visible warning, and `--apply`
applies a verified patch to a clean git worktree.

### Optional: the REST API and dashboard

The API and the built dashboard run from the repository too:

```bash
uv run uvicorn api.main:app --reload --port 8080
npm --prefix web ci && npm --prefix web run dev
```

Or as the single image the repository ships:

```bash
docker build -t raksa . && docker run --rm -p 8080:8080 raksa
```

`GET /api/v1/health` answers
`{"status":"ok","version":"...","ledger":"persistent"|"ephemeral","execution_modes":{...}}`:
`ledger` comes from `RAKSA_LEDGER_EPHEMERAL`, and `execution_modes` maps every
execution mode to the isolation sentence of `raksa_core/sandbox/labels.py`. The
ledger of finished runs is stored at `RAKSA_LEDGER_PATH` (`.raksa/ledger.sqlite3`
by default). In the image the working directory is owned by root while the
process runs as user `raksa`, so `raksa gate` inside the container needs a
writable `RAKSA_LEDGER_PATH`; mount a volume there to keep the ledger across
restarts:

```bash
docker run --rm -p 8080:8080 \
  -v raksa-ledger:/data -e RAKSA_LEDGER_PATH=/data/ledger.sqlite3 raksa
```

Without a volume the ledger lives in the container's filesystem and is lost on
restart. A self-hoster who does not need history can instead set
`RAKSA_LEDGER_EPHEMERAL=true`, which puts the ledger in a temporary directory
removed when the run ends; `/api/v1/health` then reports `"ledger": "ephemeral"`.

## Setup 2: Local LLM with Ollama

Ollama serves an OpenAI-compatible API on `http://127.0.0.1:11434/v1`, so no
request leaves the machine.

### Install Ollama and pull a model

Install Ollama from its installer (or `brew install --cask ollama-app` on macOS),
start it, and pull a model:

```bash
ollama serve
ollama pull qwen2.5:3b
```

`ollama serve` listens on `127.0.0.1:11434` by default and must be running
before `ollama pull` on a Linux install without the desktop app. A small model
often answers with a malformed attack plan, which ends the run as
`LLM_PROVIDER_ERROR`; a larger model gives more usable plans. The sandbox is
still the Docker one from Setup 1 unless `DAYTONA_API_KEY` is set.

### Point Raksa at Ollama

```bash
export RAKSA_LLM_BASE_URL=http://127.0.0.1:11434/v1
export RAKSA_LLM_API_KEY=ollama
export RAKSA_LLM_MODEL=qwen2.5:3b
export RAKSA_SANDBOX_PREFERENCE=docker
uv run raksa gate fixtures/idor-invoice
```

`RAKSA_LLM_API_KEY` is required even though Ollama ignores the value: an empty
key makes `raksa gate` end with `LLM_PROVIDER_ERROR` before any model call.

### What this setup needs

- Docker, the sandbox image of Setup 1, and the model pulled once.
- `RAKSA_SANDBOX_PREFERENCE=docker` unless `DAYTONA_API_KEY` is also set:
  Daytona is chosen first when its key exists.
- Enough memory and time for the model. `RAKSA_TOTAL_SCAN_TIMEOUT_SECONDS`
  (default 60) bounds the whole scan; a slow local model may need more.

## Setup 3: OpenRouter with Daytona

OpenRouter is the default LLM endpoint, and Daytona is the cloud sandbox of
issue [#140](https://github.com/maziazi-labs/raksa/issues/140). This setup runs
the target in a Daytona sandbox and starts no local container.

### Set the keys

```bash
export RAKSA_LLM_BASE_URL=https://openrouter.ai/api/v1
export RAKSA_LLM_API_KEY=<your OpenRouter key>
export RAKSA_LLM_MODEL=<a model id OpenRouter lists>
export DAYTONA_API_KEY=<your Daytona key>
```

Leave `RAKSA_SANDBOX_PREFERENCE` at `auto` (the default) or set
`RAKSA_SANDBOX_PREFERENCE=daytona`.

### Build the Daytona snapshot once

The snapshot build command below reads `.env`, so copy `.env.example` to
`.env` and fill in `DAYTONA_API_KEY` there (or pass `--env-file` with your own
file).

Raksa starts every Daytona sandbox from a prebuilt snapshot named
`raksa-sandbox-<12 hex>`, where the hex is a hash of `daytona.Dockerfile`, the
files it copies, and the recipe in `raksa_core/sandbox/snapshot.py`. A scan
never builds a snapshot: a missing snapshot ends the run with
`SANDBOX_UNAVAILABLE`.

Build it once in your Daytona account:

```bash
uv run --env-file .env python -m raksa_core.sandbox.daytona_template
```

The command is safe to repeat: an active snapshot is reused, an inactive one
is activated, and a new snapshot is built when a file changed the name. The
snapshot installs `raksa_core/sandbox/requirements.txt` (the same package list
as the Docker image), `_raksa_boot.py` and `_raksa_probe.py`, and runs as user
`1000:1000`. It holds no canary value and no target code.

### Run the gate

```bash
uv run raksa gate fixtures/idor-invoice
```

stderr names the runners that were not used and why, for example
`raksa gate: sandbox LIVE_DOCKER_SANDBOX not used: ...`. A successful run
reports `Execution mode: LIVE_DAYTONA_SANDBOX`.

## The public demo on Render

Judges open a public URL without an account, so the demo runs on a Render free
web service. The service uses the Docker runtime, builds from `./Dockerfile`,
has auto-deploy off (only the release workflow deploys), and sets its health
check path to `/api/v1/health`.

Why Render over the other no-card options, checked against vendor documentation
on 2026-12-26. No cold-start latency number is listed here: Raksa has not
measured one, and a cold-start request is reported apart from the latency target.

| Host | Cold start | Persistent disk | Price | Card required | Source (checked) |
| --- | --- | --- | --- | --- | --- |
| Render Free web service | Spins down after 15 minutes without inbound traffic and spins back up on the next HTTP request | No: free services cannot attach a persistent disk; local files are lost on spin-down or redeploy | $0 for the free instance; 750 free instance-hours per workspace per month | No | [render.com/docs/free](https://render.com/docs/free) (2026-12-26) |
| Fly.io Free plan | Machines can auto-stop when idle and restart on request | Yes: volumes give persistent data ($0.15/GB/month, up to 5 GB on Free) | $0/month with $5 of monthly usage credit; a running shared-cpu-1x 256 MB machine costs $2.19 per 30 days | Yes for ongoing free credit ($1 one-time credit without a card) | [docs.fly.io/about/pricing](https://docs.fly.io/about/pricing) (2026-12-26) |
| Railway Free plan | Small apps sleep when idle and wake on request | Yes: volumes give persistent data (4 GB on Free) | $0/month with $5 of free usage per month | No | [docs.railway.com/reference/pricing/plans](https://docs.railway.com/reference/pricing/plans), [guides/volumes](https://docs.railway.com/guides/volumes) (2026-12-26) |

### Environment on Render

```bash
DAYTONA_API_KEY=<your Daytona key>
RAKSA_LLM_BASE_URL=https://openrouter.ai/api/v1
RAKSA_LLM_API_KEY=<your OpenRouter key>
RAKSA_LLM_MODEL=<a model id OpenRouter lists>
RAKSA_PUBLIC_DEMO=true
RAKSA_LEDGER_EPHEMERAL=true
```

`RAKSA_PUBLIC_DEMO=true` removes Docker from the runner candidates: the public
demo never runs pasted code on the API host, and the demo limits apply.
`RAKSA_LEDGER_EPHEMERAL=true` keeps the ledger in a temporary directory because
Render free has no persistent disk, so `GET /api/v1/health` reports
`"ledger": "ephemeral"` along with `"execution_modes"`. Unknown scan ids keep
the plain 404 of [#66](https://github.com/maziazi-labs/raksa/issues/66).

### Deploys and live checks

The `image` job of [`.github/workflows/pipeline.yml`](../../.github/workflows/pipeline.yml)
passes `version-tag: ${{ needs.versioning.outputs.tag_name }}`, the
`DEPLOY_WEBHOOK_URL` secret (the Render deploy hook), and
`health-url: ${{ vars.DEMO_URL }}/api/v1/health` only when
`needs.versioning.outputs.tag_name` is not empty. Deploys therefore happen only
for a tagged release, never on a pull request. A `workflow_dispatch` input
`run-live` runs `uv run pytest tests/sandbox -m live` with the
`DAYTONA_API_KEY` secret to check the real Daytona runner on demand.

### Owner actions

The owner creates the Render account and free web service, installs the
secrets above plus the repository `DEPLOY_WEBHOOK_URL` secret and `DEMO_URL`
variable, and sets a spending limit at the LLM provider. Daytona runs on free
credits only; the global daily budget of
[#69](https://github.com/maziazi-labs/raksa/issues/69) must merge before the
URL is shared.

There is no keep-alive: 24/7 uptime would use about 744 of Render's 750 free
instance-hours a month for this workspace.
[#85](https://github.com/maziazi-labs/raksa/issues/85) opens the URL a minute
before each judging slot instead; the cold-start request is reported apart from
the latency target.

## What leaves the machine

The table lists every outbound connection of each setup. Nothing else is sent
by Raksa.

| Setup | Leaves the machine | Where | Holds |
| --- | --- | --- | --- |
| Docker only | The target source (comments replaced, Python files only), flagged sinks, routes, tenant A credentials, and after an exploit the redacted transcripts | Your LLM endpoint (`RAKSA_LLM_BASE_URL`), e.g. `https://openrouter.ai/api/v1` | Canary values and tenant B's credentials are redacted before a prompt is built |
| Ollama | Nothing: the LLM endpoint is `http://127.0.0.1:11434` on the same machine | none | — |
| OpenRouter with Daytona | The same LLM input as Docker only, plus the target bundle, canary values, boot/probe scripts and requests uploaded into the sandbox | `https://openrouter.ai/api/v1` (LLM) and Daytona cloud (sandbox, under your account) | The sandbox has no egress; the LLM input is fenced and redacted |
| `raksa check` or MCP `raksa_check_dependencies` | Package names read from a manifest | `https://pypi.org/pypi/{name}/json` | Package name only |

Details:

- **The LLM endpoint** receives the source of the target from `load_target`
  with comments replaced by `# [REDACTED_COMMENT]` (Python files only, inside
  a random fence tag), the routes and sinks, tenant A's headers, and after an
  exploit the redacted transcripts. Canary values, tenant B's credentials and
  the API key never enter a prompt.
- **The sandbox** (Docker locally or Daytona in the cloud) receives the target
  bundle, the generated canary values and the request payloads. The Docker
  sandbox runs with `--network=none`; the Daytona sandbox runs the target in
  its own network namespace with only `lo`. In both, the target cannot reach
  the internet.
- **The ledger** stays on disk at `RAKSA_LEDGER_PATH`
  (`.raksa/ledger.sqlite3` by default), with mode `0600`. Nothing sends it
  anywhere. `RAKSA_LEDGER_EPHEMERAL=true` puts it in a temporary directory that
  is removed when the run ends.
- **`raksa gate`** does not call PyPI. Only `raksa check` and the MCP tool
  `raksa_check_dependencies` look up package names.

## Troubleshooting by `DegradedReason`

A degraded run prints `ERROR_DEGRADED`, `Reason: <value>` and exits with code
`2` (or `0` with `--fail-open`, plus a warning on stderr).
`degraded_reason` is one of the six values the contract
(`raksa_core/schemas.py`) defines.

### `UNSUPPORTED_DEPENDENCIES`

The app needs packages that the sandbox does not have. The static scan puts
the missing distributions in `StaticScanResult.missing_deps`, computed by
`raksa_core/recon/imports.py` against `SANDBOX_MODULES`. The sandbox images
install only `raksa_core/sandbox/requirements.txt`.

- Nothing is installed on the host: the target runs in the sandbox. Use one of
  the sandbox packages (FastAPI, Starlette, Uvicorn, Pydantic, HTTPX, PyJWT,
  python-multipart, SQLAlchemy, aiosqlite), or guard the import with
  `try`/`except ImportError` so the target can boot without it.
- The full list is in the scan's `static_result.missing_deps` (`--json` or
  `--report <path>.json`).
- Current limit: no code path of the pipeline raises this reason yet. A
  missing package makes the target fail to import inside the sandbox, which
  ends the run as `SANDBOX_BOOT_ERROR`, and `static_result.missing_deps` still
  lists the package.

### `SANDBOX_BOOT_ERROR`

The target did not start in the sandbox: the boot script
(`raksa_core/sandbox/_raksa_boot.py`) raised, or the target did not answer on
the health route within the boot timeout (60 seconds).

- `raksa gate` reports `Review: the target did not start`, and the attack
  stage's trace detail says the same.
- Check that the target imports only sandbox packages and boots without
  external services. A required database, cache or identity provider is
  detected before the sandbox starts and ends the run as
  `UNSEEDABLE_DYNAMIC_CHECK`.
- A missing sandbox package ends here too (see `UNSUPPORTED_DEPENDENCIES`
  above); `static_result.missing_deps` lists it.
- Rebuild the Docker image (`docker build ...` in Setup 1) after a pull: the
  image holds the sandbox packages, not the target.

### `UNSEEDABLE_DYNAMIC_CHECK`

The dynamic check could not be seeded (`raksa_core/seeding.py`). The usual
causes:

- **A hard external dependency**: a connection string, a client constructor or
  a required environment variable of a database, cache or identity provider.
  The sandbox has no network egress, so the target cannot boot there. Swap the
  service for an in-memory store or SQLite, or give the variable a literal
  default (a read with a default is not a hard dependency).
- **A flagged class with no usable secret**: an IDOR or SQLi check needs a
  tenant-owned in-memory record of another tenant, or a read of
  `RAKSA_CANARY_TENANT_B` / `RAKSA_CANARY_SQLITE_SECRET`; command injection
  and path traversal need the target to be reachable with the file canary
  `/etc/raksa_canary.txt`. A flagged class without one is never reported as a
  pass.

The `Review:` line names the class, the provider or the file and line. The
static findings stay in the result.

### `SANDBOX_UNAVAILABLE`

No sandbox runner is available, or the runner could not start one. The
`raksa gate: sandbox ... not used:` line on stderr names why each runner was
left out. The selection reasons come from
`raksa_core/sandbox/selection.py`:

| Reason on stderr | Meaning |
| --- | --- |
| `DAYTONA_API_KEY is not set.` | Daytona has no key |
| `RAKSA_SANDBOX_PREFERENCE forces docker.` | Daytona skipped on purpose |
| `Docker never runs on the host of the public demo.` | `RAKSA_PUBLIC_DEMO=true` |
| `RAKSA_SANDBOX_PREFERENCE forces daytona.` | Docker skipped on purpose |
| `The Docker daemon does not answer, or its check raised.` | Docker is not running or not reachable |

- **Docker**: start the daemon (`docker info`), and build `raksa-sandbox:local`
  with the command of Setup 1. A missing image, an unreachable daemon or a
  directory the daemon cannot see ends the run with the fixed review reason
  `no sandbox runner is available on this machine`; the exact runner error is
  `the image 'raksa-sandbox:local' is not on this machine; build it with
  `docker build -f raksa_core/sandbox/docker.Dockerfile -t raksa-sandbox:local
  raksa_core/sandbox``, and `raksa_core/sandbox/docker_runner.py` raises it. A
  daemon that shares no host directory also asks for `RAKSA_SANDBOX_WORKDIR`.
- **Daytona**: set `DAYTONA_API_KEY` and build the snapshot with
  `uv run --env-file .env python -m raksa_core.sandbox.daytona_template`. A
  missing snapshot or a failed Daytona call ends the run with the same fixed
  review reason; the runner raises `the snapshot '<name>' does not exist; build
  it with ...` (`SnapshotMissingError`) or `daytona could not <action>:
  <ErrorType> (HTTP <status>)` (`DaytonaCallError`) in
  `raksa_core/sandbox/daytona_factory.py`.
- A forced preference that is not available leaves no runner at all:
  `RAKSA_SANDBOX_PREFERENCE=daytona` without a key is degraded, and so is
  `RAKSA_SANDBOX_PREFERENCE=docker` without a daemon.

### `LLM_PROVIDER_ERROR`

The language model provider failed: no key, no model, an endpoint that does
not answer, or three consecutive provider errors.

- Check the variables of the table in Setup 1: `RAKSA_LLM_API_KEY`,
  `RAKSA_LLM_MODEL` and `RAKSA_LLM_BASE_URL` (default
  `https://openrouter.ai/api/v1`).
- For OpenRouter, confirm the model id is one the account may use and the key
  has credit. The client retries 429 and 5xx with backoff and then tries
  `RAKSA_FALLBACK_MODEL`, if set. A rejected key prints lines such as
  `API call failed on attempt 1 (AuthenticationError)` on stderr before the
  final `Review: the language model provider failed`.
- For Ollama, confirm `ollama serve` is running and the model is pulled:
  `curl http://127.0.0.1:11434/v1/models`. Use `RAKSA_LLM_API_KEY=ollama`
  (any non-empty value). A small model that answers with an invalid tool call
  ends here too; try a larger model.

### `SCAN_TIMEOUT`

The scan used its time, its LLM calls or its patch attempts. The scan budget is
one deadline for everything.

| Variable | Default | Meaning |
| --- | --- | --- |
| `RAKSA_TOTAL_SCAN_TIMEOUT_SECONDS` | `60` | Whole scan deadline |
| `RAKSA_MAX_LLM_CALLS` | `8` | LLM calls per scan; every attack plan, patch and repair retry counts |
| `RAKSA_MAX_PATCH_ATTEMPTS` | `2` | Patch attempts per scan, capped at 2 |

- Raise `RAKSA_TOTAL_SCAN_TIMEOUT_SECONDS` for a slow model or a slow sandbox.
- A local model on a small machine is often slower than the budget; raise the
  timeout or use a smaller fixture.
- `raksa gate --no-patch` skips the remediation and verification stages and
  needs fewer calls.

## Other failure messages

- A target that cannot be loaded (empty directory, unreadable `raksa.yaml`,
  ambiguous entry file, target over 1 MB) ends before the pipeline with
  `nothing was checked.` and exit code `2`.
- A crash of the pipeline ends with `internal error (<Type>)` and exit code
  `2`, never with code `1`.
- `raksa gate --base <ref>` needs `--git-diff`; `--apply` cannot be combined
  with `--no-patch` and needs a clean git worktree of tracked files.
