---
description: What leaves your machine, and where it goes.
---

# Data and privacy

| You use | What leaves your machine | Where it goes |
| --- | --- | --- |
| raksa check, editor tools | Package names | pypi.org |
| raksa gate with a local model | Nothing | Nowhere |
| raksa gate with a cloud model | Your Python code without comments | Your AI provider |
| raksa gate with Daytona | The same, plus a copy of the app | Your AI provider and Daytona |
| The demo website | The code you paste | An AI provider and Daytona |

## What the AI model never sees

* The planted secrets
* The sign-in details of the second test customer
* Your API keys

## Before you use a cloud model

Remove real passwords and keys from your code. Raksa removes comments, but it cannot recognise every secret.

## The history file

Finished runs are stored on your machine in `.raksa/ledger.sqlite3`. Secrets are blacked out first. Nothing sends this file anywhere.

## Report a security problem

Do not open a public issue.

* [Send a private report](https://github.com/maziazi-labs/raksa/security/advisories/new)

## Related pages

* [Run Raksa yourself](../guides/self-hosting.md)
* [Settings](settings.md)
