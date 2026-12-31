---
description: Every command and option in v1.0.0.
---

# Commands

Start each command with one of these. Use the second one for `gate`.

```bash
uvx --from "git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa
```

```bash
uvx --from "raksa[gate] @ git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa
```

## raksa check

Reads a file or folder and lists risky lines and missing packages.

| Option | Meaning |
| --- | --- |
| --json | Print the result as JSON |

## raksa gate

Attacks a copy of the app and tests a fix.

| Option | Meaning |
| --- | --- |
| --no-patch | Stop after a proven leak |
| --apply | Write a verified fix to a clean Git folder |
| --report FILE | Save a report. A name ending in .json gives JSON |
| --json | Print the result as JSON |
| --git-diff | Test the changed routes first |
| --base REF | Compare with this Git reference. Needs --git-diff |
| --fail-open | Exit 0 when the test could not finish |

`--apply` cannot be used with `--no-patch`.

## raksa mcp

Starts the server for your editor.

| Option | Meaning |
| --- | --- |
| --workspace FOLDER | The only folder the server may read |

## raksa ledger verify

Checks that the history of past runs was not changed by accident.

## raksa version

Prints the installed version.

## Related pages

* [Settings](settings.md)
* [Read a verdict](../learn/verdicts.md)
