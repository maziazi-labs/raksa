---
description: Keep your code on your own machine.
---

# Run Raksa yourself

Choose a setup by how much may leave your machine.

| Setup | Your code goes to | You need |
| --- | --- | --- |
| Local model and Docker | Nowhere | Docker, Ollama and enough memory |
| Cloud model and Docker | Your AI provider | Docker and an API key |
| Cloud model and Daytona | Your AI provider and Daytona | Two API keys, no Docker |

## Get Raksa

```bash
git clone --branch v1.0.0 --depth 1 https://github.com/maziazi-labs/raksa.git && cd raksa
uv sync --locked --all-extras
cp .env.example .env
```

## Local model and Docker

Build the sandbox image, then point Raksa at Ollama.

```bash
docker build -f raksa_core/sandbox/docker.Dockerfile -t raksa-sandbox:local raksa_core/sandbox
export RAKSA_LLM_BASE_URL=http://127.0.0.1:11434/v1
export RAKSA_LLM_API_KEY=ollama
export RAKSA_LLM_MODEL=qwen2.5:3b
export RAKSA_SANDBOX_PREFERENCE=docker
uv run raksa gate fixtures/idor-invoice
```

Ollama ignores the key, but Raksa stops when it is empty. A small model may be too slow for the 60 second limit.

## Run the website and the API

```bash
docker build -t raksa .
docker run --rm -p 8080:8080 --env-file .env raksa
```

Open `http://localhost:8080` in your browser. The container cannot start Docker sandboxes, so set `DAYTONA_API_KEY` in `.env` to run live tests.

{% hint style="warning" %}
The history of past runs is lost when the container stops. To keep it, mount a volume and set `RAKSA_LEDGER_PATH` to a file inside it.
{% endhint %}

## Related pages

* [Settings](../reference/settings.md)
* [Data and privacy](../reference/data-and-privacy.md)
* [Read the full self-hosting page on GitHub](https://github.com/maziazi-labs/raksa/blob/main/docs/public/self-hosting.md)
