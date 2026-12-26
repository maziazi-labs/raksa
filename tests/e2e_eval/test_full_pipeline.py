"""Measure the whole Flow 2 pipeline with a real language model and a real sandbox.

Every fixture runs at least five times. The run writes the JSON results and the
Markdown table under ``tests/e2e_eval/results/`` and prints the table.

It calls a paid provider and starts real sandboxes, so it runs only when the
``live`` marker is asked for, and never on a pull request:

    uv run --env-file .env pytest tests/e2e_eval -m live

The prices and the cost limit are read from the environment (see
``docs/public/benchmark.md``).
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from collections import Counter
from pathlib import Path

import pytest

from raksa_core.fixtures import FixtureError, list_fixtures
from raksa_core.settings import get_settings
from tests.e2e_eval.eval_harness import (
    DEFAULT_FIXTURES_DIR,
    DISCLAIMER,
    RESULTS_JSON,
    RESULTS_MD,
    EvalConfigError,
    Evaluation,
    build_llm,
    build_runners,
    live_run_once,
    load_config,
    refusal_on_pull_request,
    render_markdown,
    run_evaluation,
    update_benchmark_doc,
    write_results,
)

pytestmark = pytest.mark.live

FIXTURES_DIR = DEFAULT_FIXTURES_DIR


def test_the_full_pipeline_is_measured_with_a_real_llm(
    capsys: pytest.CaptureFixture[str],
) -> None:
    refusal = refusal_on_pull_request(os.environ)
    if refusal is not None:
        pytest.exit(refusal, returncode=4)

    settings = get_settings()
    if not settings.llm_api_key.get_secret_value().strip():
        pytest.fail("RAKSA_LLM_API_KEY is not set; this evaluation calls a paid language model")
    try:
        config = load_config(settings, os.environ)
        fixtures = list_fixtures(FIXTURES_DIR)
        runners = build_runners(settings)
    except (EvalConfigError, FixtureError) as error:
        pytest.fail(str(error))

    llm = build_llm(settings)

    async def evaluate() -> Evaluation:
        with tempfile.TemporaryDirectory(prefix="raksa-eval-ledger-") as directory:
            run_once = live_run_once(
                llm=llm,
                runners=runners,
                settings=settings,
                ledger_path=Path(directory) / "ledger.sqlite3",
                pricing=config.pricing,
            )
            return await run_evaluation(fixtures, config, run_once)

    evaluation = asyncio.run(evaluate())
    markdown = render_markdown(evaluation, config)
    json_path, md_path = write_results(config.results_dir, evaluation, config, markdown)
    doc_path = update_benchmark_doc(markdown)

    with capsys.disabled():
        print("\n\n" + markdown + "\n")

    assert json_path.is_file() and json_path.stat().st_size > 0
    assert md_path.is_file()
    assert md_path.read_text(encoding="utf-8") == markdown
    assert markdown in doc_path.read_text(encoding="utf-8")
    assert DISCLAIMER in markdown
    assert config.model in markdown
    assert config.date in markdown
    assert config.commit in markdown
    assert json_path.name == RESULTS_JSON and md_path.name == RESULTS_MD

    if not (evaluation.stopped_at_cost_limit or evaluation.stopped_at_unknown_cost):
        counts = Counter(record.fixture_id for record in evaluation.records)
        assert set(counts) == {fixture.spec.id for fixture in fixtures}
        assert all(count >= config.runs_per_fixture for count in counts.values())
