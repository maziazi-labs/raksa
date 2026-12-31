---
description: Five stages, from reading your code to a tested fix.
---

# How Raksa works

An AI model suggests. Ordinary code decides. Every result comes from something Raksa measured, never from what the model said.

## The five stages

| Stage | What happens | Who decides |
| --- | --- | --- |
| 1. Recon | Finds the routes and risky lines | Code |
| 2. Attack | Sends requests to a copy of the app | The model suggests, code confirms |
| 3. Remediation | Writes a small change that closes the leak | The model suggests, code checks it |
| 4. Verification | Repeats the attack on a second copy | Code |
| 5. Ledger | Records the run | Code |

## The planted secret

Before the attack, Raksa hides a random value where only Tenant B should see it. If Tenant A receives that value, the leak is a fact.

For the second copy, Raksa makes a new value. A fix that only hides the old one fails.

## What counts as a working fix

A fix must pass all of these tests:

1. The app still starts.
2. The same attack no longer returns the secret.
3. Normal requests work as they did before.

If time runs out first, the result goes to a person for review.

## Why your computer is safe

The attacked copy runs in a sandbox with no internet access. The code you scan is treated as hostile, and comments are removed before the model sees it.

## Related pages

* [Read a verdict](verdicts.md)
* [What Raksa cannot tell you](limits.md)
* [Read the architecture on GitHub](https://github.com/maziazi-labs/raksa/blob/main/docs/public/architecture.md)
