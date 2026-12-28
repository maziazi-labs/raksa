"""The public demo deploys to Cloudflare Containers from a release only."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CONTAINER_ENV = (
    "DAYTONA_API_KEY",
    "RAKSA_LLM_API_KEY",
    "RAKSA_LLM_BASE_URL",
    "RAKSA_LLM_MODEL",
    "RAKSA_FALLBACK_MODEL",
    "RAKSA_PUBLIC_DEMO",
    "RAKSA_LEDGER_EPHEMERAL",
)


def test_wrangler_config_matches_the_worker_and_the_image() -> None:
    config = json.loads((ROOT / "wrangler.jsonc").read_text(encoding="utf-8"))

    assert config["main"] == "deploy/cloudflare/worker.js"
    assert (ROOT / config["main"]).is_file()
    container = config["containers"][0]
    assert container["scheduling_policy"] == "durable_object"
    assert container["images"]["base"]["dockerfile"] == "./Dockerfile"
    assert (ROOT / "Dockerfile").is_file()
    binding = config["durable_objects"]["bindings"][0]
    assert binding["class_name"] == container["class_name"]
    assert config["exports"][container["class_name"]]["storage"] == "sqlite"
    assert config["vars"]["RAKSA_PUBLIC_DEMO"] == "true"
    assert config["vars"]["RAKSA_LEDGER_EPHEMERAL"] == "true"


def test_the_worker_starts_the_container_with_the_api_environment() -> None:
    worker = (ROOT / "deploy" / "cloudflare" / "worker.js").read_text(encoding="utf-8")

    for name in CONTAINER_ENV:
        assert f'"{name}"' in worker
    assert "enableInternet: true" in worker
    assert 'headers.get("cf-connecting-ip")' in worker
    assert 'headers.set("x-forwarded-for", clientIp)' in worker


def test_the_workflow_deploys_only_a_tagged_release_and_smoke_tests_it() -> None:
    workflow = (ROOT / ".github" / "workflows" / "pipeline.yml").read_text(encoding="utf-8")

    assert re.search(
        r"  deploy:\n    needs: \[versioning\]\n    if: [^\n]*tag_name != ''",
        workflow,
    )
    assert "wrangler deploy" in workflow
    assert "vars.DEMO_URL" in workflow
    assert "DEPLOY_WEBHOOK_URL" not in workflow
