---
description: Get hints about your own code in one command.
---

# Your first check

`raksa check` reads your code and lists risky lines. It does not run your code, use an AI model or need an account.

## Before you start

You need Python 3.12 or later and uv, a tool that runs Python programs.

* [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

{% hint style="danger" %}
Do not run `uvx raksa` or `pip install raksa`. That name on PyPI belongs to another project. Use the full address below.
{% endhint %}

## Check a sample

Download the sample app. It leaks on purpose, so never put it online.

```bash
mkdir -p ~/raksa-practice && cd ~/raksa-practice
curl -fsSLO https://raw.githubusercontent.com/maziazi-labs/raksa/v1.0.0/fixtures/idor-invoice/app.py
```

```bash
uvx --from "git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa check .
```

Raksa points at `app.py:50`, where an invoice is looked up without checking its owner.

## Check your own code

Go to your project folder and run the same command. Replace the dot with a file or folder name to check only that part.

## Read the answer

| Exit code | Meaning |
| --- | --- |
| 0 | No risky line was found |
| 1 | At least one line or package needs a look |

These are hints, not proof. To find out whether a hint is a real leak, run the gate.

* [Prove a leak with the gate](../guides/gate.md)
