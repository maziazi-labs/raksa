---
description: Short answers for people who are new to Raksa.
---

# Common questions

## Why was Raksa made?

Small teams build apps with AI faster than they can check the code. The goal of Raksa is to catch a leak before release, and to prove that the fix works.

## How urgent is this?

AI-generated code added a known security flaw in 45% of the tasks in Veracode's 2025 study. Fixing half of the most common flaws takes six to seven months. A leak that goes live can stay open for a long time.

* [All the numbers and their sources](../README.md)

## Who is it for?

Small teams that build with Python and FastAPI, and have no security expert.

## Do I need to be a programmer?

Not to try the demo. To check your own app, you need its code and a terminal.

## Does Raksa attack my live website?

No. It attacks a copy of the code in a sandbox with no internet access. It never contacts your live site.

## Will it change my code?

Only if you run `raksa gate` with `--apply`. Even then, it writes only a fix that passed every test.

## Does a pass mean my app is safe?

No. It means that this run found no leak.

* [What Raksa cannot tell you](../learn/limits.md)

## Is my code private?

That depends on how you run Raksa. With a local model, nothing leaves your machine.

* [Data and privacy](../reference/data-and-privacy.md)

## What does it cost?

Raksa is free and open source under the Apache License 2.0. You pay your AI provider for each run. In our tests a run cost about $0.0015.

## Which languages does it support?

Python apps built with FastAPI. Other frameworks are planned.

## Why is my check red when a fix is ready?

The fix is a suggestion. The check turns green after you apply it and run Raksa again.

* [Read a verdict](../learn/verdicts.md)
