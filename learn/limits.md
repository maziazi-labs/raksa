---
description: Know what a pass does not mean.
---

# What Raksa cannot tell you

A pass covers one run, on one version of your code. Keep your other reviews and tests.

## What it does not cover

* Apps that are not built with Python and FastAPI
* Problems outside the four kinds that Raksa attacks
* Attacks that need several steps, a delay or a real session
* Apps that need an outside database or sign-in service to start
* Secrets that leak into logs instead of a response

## What a verified fix does not mean

* The fix may not be the neatest one. Read it before you merge.
* Raksa compares the shape of normal answers, not every value in them.
* A fix that blocks part of an attack instead of its cause can still pass in rare cases.

## Lines that were not attacked

Raksa lists risky lines that it could not test. Nothing was proven about them, good or bad.

## Related pages

* [Test results](../reference/test-results.md)
* [Read every known gap on GitHub](https://github.com/maziazi-labs/raksa/blob/main/docs/public/verification.md)
* [Read the threat model on GitHub](https://github.com/maziazi-labs/raksa/blob/main/docs/public/threat-model.md)
