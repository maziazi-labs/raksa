---
description: Find the message you see and what to do about it.
---

# Fix a problem

`ERROR_DEGRADED` means the test did not finish. The line that starts with `Reason:` names the cause.

## LLM_PROVIDER_ERROR

The AI model did not answer.

* Check `RAKSA_LLM_API_KEY`, `RAKSA_LLM_MODEL` and `RAKSA_LLM_BASE_URL`.
* Check that your account has credit.
* On a pull request from a fork, this is expected.

## SANDBOX_UNAVAILABLE

Raksa could not start a sandbox.

* Start Docker, then run `docker info` to check it.
* Build the image `raksa-sandbox:local`.
* When you use Daytona, check `DAYTONA_API_KEY`.

## SANDBOX_BOOT_ERROR

Your app did not start in the sandbox. It may import a package that the sandbox does not have, or need a service on the internet.

## UNSEEDABLE_DYNAMIC_CHECK

Raksa found no place to plant a secret, or your app needs an outside database. Use SQLite or data in memory for the test.

## SCAN_TIMEOUT

The run took too long. Raise the limit:

```bash
export RAKSA_TOTAL_SCAN_TIMEOUT_SECONDS=120
```

## NO_BASELINE_SMOKE_TESTS

Raksa had no normal request to compare with. Add `smoke_requests` to `raksa.yaml`.

* [See an example of raksa.yaml](../guides/gate.md)

## ModuleNotFoundError when you run the gate

The `[gate]` part is missing from the command.

* [Copy the full command](../reference/commands.md)

## The editor shows no Raksa tools

* Run the `uvx` command from your settings in a terminal. The error appears there.
* Check that `--workspace` is a full path.
* Restart the editor.

## Still stuck?

* [Ask on GitHub](https://github.com/maziazi-labs/raksa/issues)
