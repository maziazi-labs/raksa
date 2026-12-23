# Connect an editor to Raksa (MCP)

Raksa exposes two read-only MCP tools over stdio so your coding agent can check
your code while you write it:

- `raksa_scan_file(path)` returns a `StaticScanResult`: routes, dangerous calls,
  Bandit findings and imports the sandbox cannot satisfy.
- `raksa_check_dependencies(manifest_path)` returns a `DependencyCheckResult`:
  whether every package a manifest names exists on PyPI.

A static finding is a hint, not a verdict. The text says "possible" until the
sandbox confirms it. Neither tool changes a file in your project, runs your code
or calls an LLM. `raksa_check_dependencies` does write a small lookup cache
(`pypi.json`) in your user cache directory.

The examples below pin Raksa to commit
`507d885f3bd00ad169db71392e75886569f1b549`, which is the first version on
`main` with the MCP server. No published PyPI release includes the server yet;
replace the commit with a newer pinned release when one ships. You also need
[`uv`](https://docs.astral.sh/uv/) on `PATH` so that `uvx` can run the server.

Replace `/absolute/path/to/your/project` with the directory the agent is allowed
to read. The server resolves that directory once at startup.

## What the server reads and which network calls it makes

| Tool | Reads | Network calls |
| --- | --- | --- |
| `raksa_scan_file` | One Python file or a directory of Python files inside the workspace | None |
| `raksa_check_dependencies` | `requirements.txt`, `pyproject.toml` or a directory holding them, inside the workspace | HTTPS GET to `https://pypi.org/pypi/{name}/json`, cached in the user cache directory (24 hours for found packages, 1 hour for 404s and 15 minutes for offline results) |

Both tools resolve the requested path, including symlinks, and refuse any path
that leaves the workspace before opening a file. Error messages tell the agent
what to pass instead and never echo file content. Nothing but the MCP protocol
goes to stdout; logs go to stderr.

`raksa_check_dependencies` is the only tool that uses the network. A confirmed
HTTP 404 marks a package as `HALLUCINATED_404`; when PyPI cannot be reached,
the package is reported as `UNVERIFIED_OFFLINE`, never as missing. An editable,
VCS, URL or local entry cannot be looked up on PyPI and is `SKIPPED_NON_PYPI`.

## Claude Code 2.1.220

Add the server to your user configuration (the `--` separates `claude mcp add`
options from the server command):

```bash
claude mcp add --transport stdio --scope user raksa -- \
  uvx --from \
  "git+https://github.com/maziazi-labs/raksa.git@507d885f3bd00ad169db71392e75886569f1b549" \
  raksa mcp --workspace /absolute/path/to/your/project
```

Or paste this into `.mcp.json` at the root of the project:

```json
{
  "mcpServers": {
    "raksa": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/maziazi-labs/raksa.git@507d885f3bd00ad169db71392e75886569f1b549",
        "raksa",
        "mcp",
        "--workspace",
        "/absolute/path/to/your/project"
      ]
    }
  }
}
```

Check the connection with `claude mcp get raksa` (it should report
`Status: ✔ Connected`). Then ask Claude to run `raksa_scan_file` on a file in
the project and `raksa_check_dependencies` on `requirements.txt`.

## Cursor 3.30.14

Paste this into `.cursor/mcp.json` inside the project, or into
`~/.cursor/mcp.json` for all projects:

```json
{
  "mcpServers": {
    "raksa": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/maziazi-labs/raksa.git@507d885f3bd00ad169db71392e75886569f1b549",
        "raksa",
        "mcp",
        "--workspace",
        "/absolute/path/to/your/project"
      ]
    }
  }
}
```

Cursor also accepts the same definition on the command line:

```bash
cursor --add-mcp '{"name":"raksa","command":"uvx","args":["--from","git+https://github.com/maziazi-labs/raksa.git@507d885f3bd00ad169db71392e75886569f1b549","raksa","mcp","--workspace","/absolute/path/to/your/project"]}'
```

Open the MCP tools panel in Cursor and confirm that `raksa_scan_file` and
`raksa_check_dependencies` appear, then call both on a file and a manifest in
the workspace.

## VS Code 1.151.1

Paste this into `.vscode/mcp.json` inside the project, or into the user
`mcp.json`:

```json
{
  "servers": {
    "raksa": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/maziazi-labs/raksa.git@507d885f3bd00ad169db71392e75886569f1b549",
        "raksa",
        "mcp",
        "--workspace",
        "/absolute/path/to/your/project"
      ]
    }
  }
}
```

VS Code also accepts the same definition on the command line:

```bash
code --add-mcp '{"name":"raksa","type":"stdio","command":"uvx","args":["--from","git+https://github.com/maziazi-labs/raksa.git@507d885f3bd00ad169db71392e75886569f1b549","raksa","mcp","--workspace","/absolute/path/to/your/project"]}'
```

In the agent chat, check that both tools are listed and call `raksa_scan_file`
with a path such as `app/main.py` and `raksa_check_dependencies` with
`requirements.txt`.

## Troubleshooting

- **"is outside the workspace"** — the full error is
  `<path> is outside the workspace <root>. Pass a path inside the workspace.`.
  Pass a relative path inside the `--workspace` directory, or restart the editor
  after changing `--workspace`. The boundary is resolved once when the server starts.
- **`uvx: command not found`** — install `uv` and open a new terminal so the
  editor's environment sees it.
- **No tools appear** — check the editor's MCP output for stderr from the
  server, and confirm that the pinned commit is reachable from this machine.
