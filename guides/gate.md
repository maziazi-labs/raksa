---
description: Attack a copy of your app and test the fix.
---

# Prove a leak with the gate

`raksa gate` attacks a copy of your app in a sealed sandbox. If something leaks, it writes a fix and tests it.

## Before you start

* Docker, running on your machine
* A key for an AI provider that supports the OpenAI format, such as OpenRouter
* The Raksa sandbox image

Build the image once:

```bash
git clone --branch v1.0.0 --depth 1 https://github.com/maziazi-labs/raksa.git && cd raksa
docker build -f raksa_core/sandbox/docker.Dockerfile -t raksa-sandbox:local raksa_core/sandbox
```

## Set your key

```bash
export RAKSA_LLM_API_KEY="your key"
export RAKSA_LLM_MODEL="a model name from your provider"
```

## Say which requests must keep working

Put a file named `raksa.yaml` next to your app. Raksa sends these normal requests before and after the fix, so a fix that breaks your app is refused.

```yaml
smoke_requests:
  - method: GET
    path: /invoices/1
    headers:
      Authorization: Bearer fake-tenant-a-token
tenant_a_headers:
  Authorization: Bearer fake-tenant-a-token
```

## Run it

```bash
uvx --from "raksa[gate] @ git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa gate .
```

The `[gate]` part is required. The run takes up to 60 seconds unless you change the limit.

## Apply the fix

Commit your work first. Raksa changes files only in a clean Git folder, and only with a fix that passed every test.

```bash
uvx --from "raksa[gate] @ git+https://github.com/maziazi-labs/raksa.git@v1.0.0" raksa gate . --apply
```

`--apply` does not test again. Run the gate once more to get a pass.

## Related pages

* [Read a verdict](../learn/verdicts.md)
* [Check every pull request](github-action.md)
* [Fix a problem](../help/troubleshooting.md)
