# Contributing

## Workflow

1. Pick an issue. Its write scope lists the files you may change, and its
   acceptance criteria say when it is done.
2. Create a branch from `main`: `feat/<issue>-<topic>` or `fix/<issue>-<topic>`.
3. Open a pull request with `Closes #<issue>` in the body.
4. Get `ci gate` green and pass the review. A maintainer squash-merges.

One pull request covers one issue. A change to `raksa_core/schemas.py` or
`raksa_core/sandbox/base.py` is a contract change and gets its own pull request.

## Checks

Run what CI runs:

```bash
uv sync --locked --all-extras
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run bandit -q -r raksa_core raksa_cli raksa_mcp api
uv run pytest
npm --prefix web run lint && npm --prefix web run typecheck
npm --prefix web test && npm --prefix web run build
```

`tests/sandbox` needs Docker: `uv run pytest tests/sandbox`. `tests/e2e_eval` calls
paid services: `uv run pytest tests/e2e_eval -m live`. Both suites are still empty.

## Dashboard on the real core

Build the sandbox image once, then start the API and the Vite dev server in two
terminals (after `uv sync --locked --all-extras`):

```bash
docker build -f raksa_core/sandbox/docker.Dockerfile -t raksa-sandbox:local raksa_core/sandbox
uv run python scripts/dev_api.py
npm --prefix web run dev
```

`scripts/dev_api.py` runs the real recon, Docker sandbox, oracles and verifier;
only the model is a recording, so no LLM key is needed. It binds to 127.0.0.1
only. `--state` picks the state the UI shows: `patched` (default),
`patch-rejected`, `no-sandbox`, `budget-used-up`, `host-busy`. The Vite dev
server already proxies `/api` to port 8080.

Re-record the API answers used by the web tests after a contract change:

```bash
uv run python scripts/record_responses.py
```

It writes one file per state to `web/src/test/responses/`, each naming the
commit and the command that produced it.

## Commits and releases

- Pull request titles follow [Conventional Commits](https://www.conventionalcommits.org):
  `<type>(<scope>): <lowercase description>`. The title becomes the commit on `main`.
- Scopes: `core`, `recon`, `sandbox`, `agents`, `oracles`, `ledger`, `cli`, `mcp`,
  `api`, `web`, `fixtures`, `bench`, `ci`.
- Do not write an issue number in the title. `Closes #12` belongs in the body.
- Never edit a version, `docs/CHANGELOG.md`, `.release-please-manifest.json` or a tag by
  hand. release-please owns them.

| Merged since the last release | Next version while on 0.x |
| --- | --- |
| `feat`, or any breaking change (`!`) | minor: 0.1.0 to 0.2.0 |
| only `fix` or `perf` | patch: 0.1.0 to 0.1.1 |
| only `docs`, `test`, `ci`, `build`, `chore`, `refactor` | no release |

release-please keeps one Release PR open. Merge it when every issue in the current
milestone is closed, so that one milestone becomes one version. That merge creates
the tag, the GitHub release and the versioned image. A bot opens the Release PR, so its CI
runs can wait for approval: approve them on the pull request, then merge when `ci gate` is
green.

**1.0.0 is a decision, not a side effect.** No commit type leads to it while the project
is on 0.x. To release it, merge a pull request titled `chore: release 1.0.0` whose body
ends with this line, then merge the Release PR:

```text
Release-As: 1.0.0
```

## Files that stay out of git

`.gitignore` ignores every Markdown file except the ones it names. Plans, specs and
drafts stay on your machine. New documents go to `docs/public/`, not to the root. CI fails when a tracked file matches `.gitignore`.
