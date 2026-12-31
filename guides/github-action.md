---
description: Stop a leaking change before it is merged.
---

# Check every pull request

Add one file to your repository. GitHub then runs Raksa on every pull request and shows a red or green check.

## 1. Save your keys

Run these in your repository folder. You type each value when asked.

```bash
gh secret set RAKSA_LLM_API_KEY
gh secret set RAKSA_LLM_MODEL
```

Not using OpenRouter? Set `RAKSA_LLM_BASE_URL` as well.

## 2. Add the workflow

Save this as `.github/workflows/raksa.yml` on your main branch. Change `path` if your app is in a subfolder.

```yaml
name: Security gate
on:
  pull_request:
permissions:
  contents: read
jobs:
  raksa:
    uses: maziazi-labs/raksa/.github/workflows/raksa.yml@v1.0.0
    with:
      path: .
    secrets:
      RAKSA_LLM_API_KEY: ${{ secrets.RAKSA_LLM_API_KEY }}
      RAKSA_LLM_MODEL: ${{ secrets.RAKSA_LLM_MODEL }}
      RAKSA_LLM_BASE_URL: ${{ secrets.RAKSA_LLM_BASE_URL }}
```

## 3. Make it block the merge

A red check only warns you. To block the merge, open your branch rules on GitHub and make `raksa / raksa gate` a required check.

## 4. Open a pull request

The check starts by itself. The result, the proof and the fix appear on the run page, and the full report is saved as `raksa-report`.

* [See a red check from a leaking change](https://github.com/maziazi-labs/raksa-action-test/actions/runs/52894447632)
* [See a green check from a safe change](https://github.com/maziazi-labs/raksa-action-test/actions/runs/51778635066)

## Pull requests from forks

GitHub does not give your keys to a fork, so the check cannot run and turns red with exit code 2. Set `fail-open: true` under `with` only if you accept merging without a check.

{% hint style="warning" %}
Never call this workflow from `pull_request_target`. That would give your keys to code from strangers.
{% endhint %}

## Related pages

* [Read a verdict](../learn/verdicts.md)
* [Fix a problem](../help/troubleshooting.md)
