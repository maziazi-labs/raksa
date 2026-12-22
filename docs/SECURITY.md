# Security policy

## Report a vulnerability

Do not open a public issue. Use
[private vulnerability reporting](https://github.com/maziazi-labs/raksa/security/advisories/new)
and include the version, the steps to reproduce and the impact.

Only the latest release receives fixes.

## What counts

Raksa runs untrusted code and sends untrusted source to an LLM, so these matter most:

- a scanned application that escapes the sandbox or reaches the network;
- a scanned application, or a comment in it, that changes a verdict;
- a planted secret, an API key or scanned source that leaks into a log, a report or
  another user's scan;
- an MCP tool that reads outside the configured workspace.

The applications in `fixtures/` are vulnerable on purpose. Never deploy them.
