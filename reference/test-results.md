---
description: What we measured, and on what.
---

# Test results

We ran the full gate 70 times in each sandbox on 29 December 2026: 14 sample apps, five runs each, with the model `gemini-2.5-flash`.

| Measure | Docker | Daytona |
| --- | --- | --- |
| Leaking runs caught | 38 of 40 | 34 of 40 |
| Safe runs wrongly flagged | 0 of 30 | 0 of 30 |
| Fixes that passed every test | 22 of 40 | 9 of 40 |
| Typical time, completed runs | 12.7 seconds | 14.5 seconds |
| Average cost of a run | $0.0017 | $0.0015 |

The demo website uses Daytona.

{% hint style="warning" %}
We wrote these 14 apps ourselves. The numbers describe these apps, not every app in the world.
{% endhint %}

## After that test

We changed how the demo uses its time, then ran the live demo again on 31 December 2026, with ten runs of each app.

| App | Result | Time |
| --- | --- | --- |
| Invoice IDOR | Leak proven and fix tested in 10 of 10 | 13.7 to 20.9 seconds |
| Admin route that may read every tenant | Passed in 10 of 10 | 5.3 to 8.1 seconds |

These are two apps, not all 14. The table above stays our full result until we repeat the whole test.

## Why so few fixes passed on Daytona

A run has a fixed time limit. In the full test on Daytona, many runs proved the leak and then ran out of time before a fix finished its tests. Raksa reports those as needing review, never as fixed.

## Related pages

* [What Raksa cannot tell you](../learn/limits.md)
* [Read the full method and every run on GitHub](https://github.com/maziazi-labs/raksa/blob/main/docs/public/benchmark.md)
* [Read our sources on GitHub](https://github.com/maziazi-labs/raksa/blob/main/docs/public/sources.md)
