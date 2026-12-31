---
description: What each result means and what to do next.
---

# Read a verdict

Every run ends with one of five results.

| Result | In plain words | Exit code |
| --- | --- | --- |
| PASS_NO_EXPLOIT_CONFIRMED | Nothing leaked in this run | 0 |
| PATCHED_VERIFIED | It leaked, and a tested fix is ready | 1 |
| BLOCKED_EXPLOIT_CONFIRMED | It leaked, and you turned fixes off | 1 |
| NEEDS_HUMAN_REVIEW | A person must decide | 1 |
| ERROR_DEGRADED | The test did not finish | 2 |

## What to do

### PASS_NO_EXPLOIT_CONFIRMED

You can merge. Check whether the report lists lines that were not attacked.

### PATCHED_VERIFIED

Apply the fix, then run Raksa again. The check stays red until your code contains the fix.

### BLOCKED_EXPLOIT_CONFIRMED

Do not merge. Run again without `--no-patch` to get a fix, or write one yourself.

### NEEDS_HUMAN_REVIEW

Read the reason. There are two common ones:

* The leak is proven, but no fix passed in time. Do not merge.
* Raksa had no normal request to compare with. Add `smoke_requests` to `raksa.yaml`.

### ERROR_DEGRADED

This is not a pass. The AI provider or the sandbox failed.

* [Fix a problem](../help/troubleshooting.md)

{% hint style="warning" %}
`--fail-open` turns exit code 2 into 0. Read the result, not only the exit code.
{% endhint %}

## Related pages

* [What Raksa cannot tell you](limits.md)
* [Words we use](../help/glossary.md)
