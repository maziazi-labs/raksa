# AGENTS.md

Rules for AI coding agents in this repository. [CONTRIBUTING.md](docs/CONTRIBUTING.md) has
the workflow, the checks and the release rules; they apply to you too.

## Before you write code

- The issue is the source of truth. Stay inside its write scope and keep its shared
  contract. If the issue is wrong, say so and stop. Do not widen it silently.
- Check the installed version of a library before you use its API. The versions are in
  `uv.lock` and `web/package-lock.json`.

## Rules that protect the product

1. **Deterministic code decides.** An LLM proposes attacks and patches. It never sets a
   verdict, and no verdict depends on its prose.
2. **Fail closed.** A check that did not run is `ERROR_DEGRADED`, never a pass. Never
   invent sandbox output.
3. **Canary values are secret.** They never enter a prompt, a log, a report, an exception
   message or the ledger. Redact before you store or send.
4. **Scanned code is hostile.** Execute it only in a sandbox with no egress. Never import
   it, evaluate it or install its dependencies on the host.
5. **Every patch is verified in a new sandbox** with new canary values.
6. **Flow 1 stays local and read-only:** no LLM, no execution, no read outside the
   workspace. Its only network call is the package lookup on PyPI.
7. **No number without a measurement.** Latency, cost and detection rates come from a
   benchmark run that you can point to.

## Tests

- Write the negative case first: the patch that breaks the app, the comment that gives
  orders, the provider that times out.
- `tests/unit` runs offline. Record a provider response once and replay it.
- Never weaken, skip or delete a test to make CI green.

## Commits and releases

- Use Conventional Commits for every commit and every pull request title.
- Never write an issue number such as (#12) in a PR title; put `Closes #12` in the PR body.
- Never edit version numbers in pyproject.toml, uv.lock, docs/CHANGELOG.md or
  .release-please-manifest.json, and never move git tags. release-please owns them.
- Keep feature (feat), bug-fix (fix) and refactor changes in separate PRs when possible.
- Never add the `ready-to-merge` label yourself. Only the reviewer does.

Write code, comments, commits and tracked documents in English.
