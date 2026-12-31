---
description: See a leak and a fix in your browser. No account, no installation.
---

# Try the demo

The demo runs real attacks on sample apps. You need a browser and nothing else.

* [Open the demo](https://raksa-demo-id.prouddune-51cd9dad.indonesiacentral.azurecontainerapps.io)

## See a leak

1. Choose **Invoice IDOR**.
2. Press **Run security gate**.
3. Read the proof. Tenant A asks for invoice 2, which belongs to Tenant B, and gets it.

Half of completed runs take under 15 seconds.

{% hint style="info" %}
You may see "patch incomplete" instead of a verified fix. The leak is still proven. Raksa ran out of time before a fix passed every test.
{% endhint %}

## See a safe app

Choose **Admin route that may read every tenant** and run it again. The code looks risky, but nothing leaks, so it passes.

## Try your own code

Paste one FastAPI file of up to 32 KB. The demo sends it to an outside AI provider and a cloud sandbox, so remove passwords and keys first. For private code, run Raksa on your own machine.

* [Check your own code in one command](first-check.md)

## Limits of the demo

| Limit | Value |
| --- | --- |
| Sample runs | 30 per hour for each visitor |
| Runs with your own code | 10 per hour for each visitor |
| All visitors together | 100 runs per day |

When the daily limit is reached, sample apps show a stored result and say so.
