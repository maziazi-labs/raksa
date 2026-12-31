---
description: Let your coding agent check code while it writes.
---

# Use Raksa in your editor

Raksa gives your coding agent two tools through MCP, a standard that connects agents to other programs. The agent can then check its own work before you see it.

## What the agent gets

| Tool | What it does | Uses the network |
| --- | --- | --- |
| raksa_scan_file | Finds risky lines in a file or folder | No |
| raksa_check_dependencies | Checks that every package exists | Yes, pypi.org only |

Both tools only read. They never change files, run your code or call an AI model.

## Claude Code

Run this in your project folder:

```bash
claude mcp add raksa -- uvx --from "git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa mcp --workspace "$PWD"
```

Check the connection:

```bash
claude mcp get raksa
```

## Cursor

Save this as `.cursor/mcp.json` in your project. Replace the last line with the full path of the project.

```json
{
  "mcpServers": {
    "raksa": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/maziazi-labs/raksa.git@v1.0.0",
               "raksa", "mcp", "--workspace", "/absolute/path/to/project"]
    }
  }
}
```

## VS Code

Save this as `.vscode/mcp.json`. The outer key is `servers`, not `mcpServers`.

```json
{
  "servers": {
    "raksa": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--from", "git+https://github.com/maziazi-labs/raksa.git@v1.0.0",
               "raksa", "mcp", "--workspace", "/absolute/path/to/project"]
    }
  }
}
```

## Ask your agent

```text
Check app.py and requirements.txt with Raksa. Explain what you find, but do not change code yet.
```

{% hint style="info" %}
An empty answer means no risky line was found. It is not proof. Only the gate runs an attack.
{% endhint %}

## Related pages

* [Prove a leak with the gate](gate.md)
* [What Raksa looks for](../learn/what-it-finds.md)
