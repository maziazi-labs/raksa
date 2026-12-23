# Raksa

Security gate for Python FastAPI services. Raksa gives fast feedback while you
code, then tries to exploit your service in a sandbox before you merge. If an
exploit works, it proposes a patch and proves in a fresh sandbox that the exploit
is dead and the service still works.

> **Status: early development (0.x).** The contracts, CI and project layout are in
> place. The checks are not. `raksa check` and `raksa gate` exit with code 2 and
> say so, because a security gate must not report success for a check it did not run.

## How it will work

| | Flow 1: while you code | Flow 2: before you merge |
| --- | --- | --- |
| Command | `raksa check --fast`, `raksa mcp` | `raksa gate` |
| Uses an LLM | No | Yes |
| Runs your code | No | Yes, in a sandbox with no network egress |
| Decides a merge | No, it only gives hints | Yes, through its exit code |

Flow 2 has five stages:

1. **Recon** finds routes, dangerous calls and unsupported imports without an LLM.
2. **Attack** asks an LLM for HTTP requests, and runs them inside the sandbox. An
   exploit counts only if the response contains a secret planted for that run.
3. **Remediation** asks an LLM for search-and-replace edits.
4. **Verification** boots the patched code in a new sandbox with new secrets. The
   exploit must fail and the requests that worked before must still work.
5. **Ledger** stores the run in a hash-chained audit log and exports a report.

The LLM proposes. Deterministic code decides every verdict.

### Exit codes of `raksa gate`

| Code | Verdict |
| --- | --- |
| `0` | `PASS_NO_EXPLOIT_CONFIRMED` |
| `1` | `BLOCKED_EXPLOIT_CONFIRMED`, `PATCHED_VERIFIED` (until you apply the patch), `NEEDS_HUMAN_REVIEW` |
| `2` | `ERROR_DEGRADED`: the live checks did not run. `--fail-open` turns this into `0` |

`PASS_NO_EXPLOIT_CONFIRMED` means that this run found no working exploit. It does
not mean that the code is secure.

## Scope of 1.0

Raksa targets self-contained FastAPI applications and four vulnerability classes:
cross-tenant access (IDOR), SQL injection, command injection and path traversal.
Services that need an external database or identity provider get static results only.

## Development

You need [uv](https://docs.astral.sh/uv/) and Node.js 22 or later.

```bash
uv sync --all-extras
uv run pytest
uv run raksa --help
```

Run the API and the dashboard in two terminals:

```bash
uv run uvicorn api.main:app --reload --port 8080
npm --prefix web ci && npm --prefix web run dev
```

Or build the single image that serves both:

```bash
docker build -t raksa . && docker run --rm -p 8080:8080 raksa
```

| Path | Content |
| --- | --- |
| `raksa_core/` | The engine: contracts, recon, sandbox, oracles, ledger |
| `raksa_cli/` | The `raksa` command |
| `raksa_mcp/` | MCP server for AI coding agents |
| `api/` | REST API, also serves the dashboard |
| `web/` | Dashboard (React, Vite, Tailwind) |
| `fixtures/` | Small FastAPI apps used as scan targets, some vulnerable on purpose |
| `docs/` | Contribution guide, agent rules, security policy, changelog and public guides |
| `tests/` | `unit` (offline), `sandbox` (Docker), `e2e_eval` (real LLM and sandbox) |

Connect Claude Code, Cursor or VS Code with the setup in [docs/public/mcp.md](docs/public/mcp.md).

See [CONTRIBUTING.md](docs/CONTRIBUTING.md) for the workflow and [SECURITY.md](docs/SECURITY.md)
to report a vulnerability. AI coding agents must read [AGENTS.md](docs/AGENTS.md) first.

## License

[Apache License 2.0](LICENSE)
