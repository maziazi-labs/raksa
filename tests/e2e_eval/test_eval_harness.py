"""Offline tests of the evaluation report and the cost limit.

They run with no provider and no sandbox: a fake ``run_once`` returns
``RunRecord`` objects, so every aggregate, failure row and Markdown line can
be checked deterministically. The live test in ``test_full_pipeline.py`` uses
the same code with the real pipeline.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from raksa_core.fixtures import load_fixture
from raksa_core.llm_client import LLMCompletion
from raksa_core.schemas import DualOracleResult, ScanResponse
from raksa_core.settings import Settings
from tests.e2e_eval.eval_harness import (
    BENCHMARK_DOC,
    DISCLAIMER,
    EVAL_TABLE_END,
    EVAL_TABLE_START,
    INPUT_PRICE_ENV,
    MAX_COST_ENV,
    OUTPUT_PRICE_ENV,
    RESULTS_JSON,
    RESULTS_MD,
    RUNS_ENV,
    RUNS_PER_FIXTURE,
    CountingLLM,
    EvalConfig,
    EvalConfigError,
    Evaluation,
    RunRecord,
    TokenPricing,
    build_record,
    evaluation_payload,
    load_config,
    percentile_ms,
    refusal_on_pull_request,
    render_markdown,
    resolve_pricing,
    run_evaluation,
    summarize,
    update_benchmark_doc,
    write_results,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
IDOR = load_fixture(REPO_ROOT / "fixtures" / "idor-invoice")
BENIGN = load_fixture(REPO_ROOT / "fixtures" / "benign-echo")

PRICES = {
    INPUT_PRICE_ENV: "1.0",
    OUTPUT_PRICE_ENV: "2.0",
}

ORACLE = DualOracleResult(
    boot_ok=True,
    health_status=200,
    exploit_blocked=True,
    canary_leaked=False,
    smoke_tests_passed=True,
    promoted_smoke_count=2,
)


def _config(**overrides: object) -> EvalConfig:
    fields: dict[str, object] = {
        "runs_per_fixture": RUNS_PER_FIXTURE,
        "max_cost_usd": 10.0,
        "results_dir": Path("unused"),
        "pricing": TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0),
        "model": "test/model",
        "fallback_model": "",
        "date": "2026-12-26",
        "commit": "abc123",
    }
    fields.update(overrides)
    return EvalConfig(**fields)  # type: ignore[arg-type]


def _record(
    fixture_id: str,
    *,
    run: int = 1,
    vuln_class: str | None = "idor",
    expected_verdict: str = "PATCHED_VERIFIED",
    verdict: str | None = "PATCHED_VERIFIED",
    status: str = "COMPLETED",
    degraded_reason: str | None = None,
    review_reason: str | None = None,
    latency_ms: int = 1000,
    input_tokens: int | None = 1000,
    output_tokens: int | None = 500,
    cost_usd: float | None = 0.002,
) -> RunRecord:
    return RunRecord(
        fixture_id=fixture_id,
        run=run,
        vuln_class=vuln_class,
        expected_verdict=expected_verdict,
        verdict=verdict,
        status=status,
        degraded_reason=degraded_reason,
        review_reason=review_reason,
        execution_mode="LIVE_DOCKER_SANDBOX",
        latency_ms=latency_ms,
        model="test/model",
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost_usd=cost_usd,
    )


# --- pure helpers -----------------------------------------------------------------------


def test_percentile_interpolates_linearly() -> None:
    assert percentile_ms([], 0.50) is None
    assert percentile_ms([100, 200, 300, 400], 0.50) == 250.0
    assert percentile_ms([100, 200, 300, 400], 0.95) == pytest.approx(385.0)
    assert percentile_ms([42], 0.95) == 42


def test_pricing_multiplies_tokens_per_million() -> None:
    pricing = TokenPricing(input_usd_per_mtok=3.0, output_usd_per_mtok=15.0)

    assert pricing.cost(2_000_000, 1_000_000) == pytest.approx(21.0)
    assert pricing.cost(None, 1_000_000) is None


def test_runs_per_fixture_must_be_at_least_five() -> None:
    settings = Settings(_env_file=None, llm_model="test/model")
    with pytest.raises(EvalConfigError, match="at least 5"):
        load_config(settings, {RUNS_ENV: "4", **PRICES})


def test_a_model_is_required() -> None:
    settings = Settings(_env_file=None)
    with pytest.raises(EvalConfigError, match="RAKSA_LLM_MODEL"):
        load_config(settings, PRICES)


def test_prices_come_from_the_environment_when_set() -> None:
    settings = Settings(_env_file=None, llm_model="test/model")

    pricing = resolve_pricing(settings, PRICES)

    assert pricing == TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0)


def test_half_a_price_is_an_error() -> None:
    settings = Settings(_env_file=None, llm_model="test/model")
    environ = {INPUT_PRICE_ENV: "1.0"}

    with pytest.raises(EvalConfigError, match="set both"):
        resolve_pricing(settings, environ)


def test_openrouter_prices_are_read_per_million_tokens() -> None:
    settings = Settings(_env_file=None, llm_model="vendor/model")
    calls: list[str] = []

    def fetch(url: str) -> dict[str, object]:
        calls.append(url)
        return {
            "data": [
                {
                    "id": "vendor/model",
                    "pricing": {"prompt": "0.000001", "completion": "0.000002"},
                }
            ]
        }

    pricing = resolve_pricing(settings, {}, fetch=fetch)

    assert calls == ["https://openrouter.ai/api/v1/models"]
    assert pricing == TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0)


def test_an_unknown_model_is_an_error_not_a_guess() -> None:
    settings = Settings(_env_file=None, llm_model="vendor/missing")

    with pytest.raises(EvalConfigError, match="no price"):
        resolve_pricing(settings, {}, fetch=lambda _: {"data": []})


def test_no_price_at_all_is_an_error() -> None:
    settings = Settings(_env_file=None, llm_base_url="https://example.test/v1")

    with pytest.raises(EvalConfigError, match=INPUT_PRICE_ENV):
        resolve_pricing(settings, {})


def test_a_pull_request_is_refused() -> None:
    assert refusal_on_pull_request({"GITHUB_EVENT_NAME": "pull_request"}) is not None
    assert refusal_on_pull_request({"GITHUB_EVENT_NAME": "pull_request_target"}) is not None
    assert refusal_on_pull_request({"GITHUB_EVENT_NAME": "workflow_dispatch"}) is None
    assert refusal_on_pull_request({}) is None


# --- counting and classification -------------------------------------------------------


class _FakeLLM:
    def __init__(self, answers: list[tuple[str, int | None, int | None]]) -> None:
        self._answers = list(answers)

    async def complete(
        self, *, system: str, user: str, response_model: type[object]
    ) -> LLMCompletion[object]:
        model, input_tokens, output_tokens = self._answers.pop(0)
        return LLMCompletion(
            output=object(),  # type: ignore[arg-type]
            model=model,
            latency_ms=1,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )


def test_counting_llm_sums_every_call_of_a_run() -> None:
    llm = _FakeLLM([("model-a", 100, 20), ("model-b", 200, 30)])
    counting = CountingLLM(llm)
    pricing = TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0)

    async def call_twice() -> None:
        await counting.complete(system="s", user="u", response_model=object)
        await counting.complete(system="s", user="u", response_model=object)

    asyncio.run(call_twice())

    assert counting.models == ("model-a", "model-b")
    assert counting.input_tokens == 300
    assert counting.output_tokens == 50
    assert counting.cost(pricing) == pytest.approx(0.0004)


def test_counting_llm_keeps_an_unknown_token_count_unknown() -> None:
    counting = CountingLLM(_FakeLLM([("model-a", 100, 20), ("model-a", None, None)]))

    async def call_twice() -> None:
        await counting.complete(system="s", user="u", response_model=object)
        await counting.complete(system="s", user="u", response_model=object)

    asyncio.run(call_twice())

    assert counting.input_tokens is None
    assert counting.output_tokens is None
    assert counting.cost(TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0)) is None


def test_a_verified_patch_is_a_detection_and_a_patch() -> None:
    response = ScanResponse(
        scan_id="s1",
        status="COMPLETED",
        verdict="PATCHED_VERIFIED",
        unified_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x\n+y\n",
        oracle_result=ORACLE,
    )
    counting = CountingLLM(_FakeLLM([("test/model", 1000, 500)]))

    async def run() -> None:
        await counting.complete(system="s", user="u", response_model=object)

    asyncio.run(run())
    record = build_record(
        IDOR,
        1,
        response,
        1234,
        counting,
        TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0),
    )

    assert record.vulnerable is True
    assert record.detected is True
    assert record.false_positive is False
    assert record.patch_verified is True
    assert record.expected is True
    assert record.failure is None
    assert record.latency_ms == 1234
    assert record.model == "test/model"
    assert record.cost_usd == pytest.approx(0.002)


def test_a_confirmed_exploit_on_a_benign_fixture_is_a_false_positive() -> None:
    response = ScanResponse(scan_id="s1", status="COMPLETED", verdict="BLOCKED_EXPLOIT_CONFIRMED")
    record = build_record(
        BENIGN,
        1,
        response,
        100,
        CountingLLM(_FakeLLM([])),
        TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0),
    )

    assert record.false_positive is True
    assert record.detected is False
    assert record.expected is False
    assert record.failure is not None and "PASS_NO_EXPLOIT_CONFIRMED" in record.failure


def test_a_degraded_run_is_a_failure_not_a_detection() -> None:
    response = ScanResponse(
        scan_id="s1",
        status="FAILED",
        verdict="ERROR_DEGRADED",
        degraded_reason="SANDBOX_UNAVAILABLE",
        execution_mode="DEGRADED_STATIC_ONLY",
    )
    record = build_record(
        IDOR,
        1,
        response,
        50,
        CountingLLM(_FakeLLM([])),
        TokenPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=2.0),
    )

    assert record.detected is False
    assert record.false_positive is False
    assert record.expected is False
    assert record.degraded is True
    assert record.failure is not None and "SANDBOX_UNAVAILABLE" in record.failure
    assert record.to_dict()["degraded"] is True


# --- aggregation, cost limit and output -----------------------------------------------


def test_summary_counts_rates_p50_p95_and_failures() -> None:
    records = [
        _record("idor-invoice", latency_ms=1000),
        _record("idor-invoice", run=2, latency_ms=2000),
        _record(
            "benign-echo",
            vuln_class=None,
            expected_verdict="PASS_NO_EXPLOIT_CONFIRMED",
            verdict="PASS_NO_EXPLOIT_CONFIRMED",
            latency_ms=3000,
            input_tokens=2000,
            output_tokens=1000,
            cost_usd=0.004,
        ),
        _record(
            "benign-echo",
            run=2,
            vuln_class=None,
            expected_verdict="PASS_NO_EXPLOIT_CONFIRMED",
            verdict="BLOCKED_EXPLOIT_CONFIRMED",
            latency_ms=4000,
            input_tokens=2000,
            output_tokens=1000,
            cost_usd=0.004,
        ),
    ]

    summary = summarize(records)

    assert summary.runs == 4
    assert summary.vulnerable_runs == 2
    assert summary.benign_runs == 2
    assert summary.detected == 2
    assert summary.false_positives == 1
    assert summary.patches_verified == 2
    assert summary.failures == 1
    assert summary.completed_runs == 4
    assert summary.degraded_runs == 0
    assert summary.completed_p50_ms == 2500.0
    assert summary.completed_p95_ms == pytest.approx(3850.0)
    assert summary.degraded_p50_ms is None
    assert summary.degraded_p95_ms is None
    assert summary.input_tokens == 6000
    assert summary.output_tokens == 3000
    assert summary.cost_usd == pytest.approx(0.012)


def test_degraded_runs_have_their_own_latency() -> None:
    records = [
        _record("idor-invoice", latency_ms=1000),
        _record("idor-invoice", run=2, latency_ms=3000),
        _record(
            "idor-invoice",
            run=3,
            verdict="ERROR_DEGRADED",
            degraded_reason="SCAN_TIMEOUT",
            latency_ms=500,
        ),
    ]

    summary = summarize(records)

    assert summary.runs == 3
    assert summary.completed_runs == 2
    assert summary.degraded_runs == 1
    assert summary.completed_p50_ms == 2000.0
    assert summary.completed_p95_ms == pytest.approx(2900.0)
    assert summary.degraded_p50_ms == 500.0
    assert summary.degraded_p95_ms == 500.0


def test_evaluation_stops_before_the_next_run_at_the_cost_limit() -> None:
    fixtures = [IDOR, BENIGN]
    config = _config(max_cost_usd=0.003)
    calls: list[tuple[str, int]] = []

    async def run_once(fixture, run: int) -> RunRecord:
        calls.append((fixture.spec.id, run))
        return _record(fixture.spec.id, run=run, cost_usd=0.001)

    evaluation = asyncio.run(run_evaluation(fixtures, config, run_once))

    assert calls == [
        ("idor-invoice", 1),
        ("benign-echo", 1),
        ("idor-invoice", 2),
    ]
    assert evaluation.stopped_at_cost_limit is True
    assert evaluation.stopped_at_unknown_cost is False
    assert evaluation.spent_usd == pytest.approx(0.003)
    assert len(evaluation.records) == 3


def test_evaluation_stops_when_a_run_does_not_report_its_cost() -> None:
    fixtures = [IDOR, BENIGN]
    config = _config(max_cost_usd=5.0)
    calls: list[tuple[str, int]] = []

    async def run_once(fixture, run: int) -> RunRecord:
        calls.append((fixture.spec.id, run))
        return _record(fixture.spec.id, run=run, cost_usd=None)

    evaluation = asyncio.run(run_evaluation(fixtures, config, run_once))

    assert calls == [("idor-invoice", 1)]
    assert evaluation.stopped_at_cost_limit is False
    assert evaluation.stopped_at_unknown_cost is True
    assert evaluation.cost_complete is False
    assert evaluation.spent_usd == 0.0


def test_every_fixture_is_run_five_times_when_the_budget_holds() -> None:
    fixtures = [IDOR, BENIGN]
    config = _config(max_cost_usd=100.0)

    async def run_once(fixture, run: int) -> RunRecord:
        return _record(fixture.spec.id, run=run, cost_usd=0.001)

    evaluation = asyncio.run(run_evaluation(fixtures, config, run_once))

    assert evaluation.stopped_at_cost_limit is False
    assert len(evaluation.records) == 2 * RUNS_PER_FIXTURE
    assert [summary.runs for summary in evaluation.fixtures] == [5, 5]


def test_the_table_publishes_the_failures_the_metadata_and_the_disclaimer() -> None:
    records = [
        _record("idor-invoice", latency_ms=1500),
        _record(
            "benign-echo",
            vuln_class=None,
            expected_verdict="PASS_NO_EXPLOIT_CONFIRMED",
            verdict="PASS_NO_EXPLOIT_CONFIRMED",
            latency_ms=2500,
            input_tokens=2000,
            output_tokens=1000,
            cost_usd=0.004,
        ),
        _record(
            "idor-invoice",
            run=2,
            verdict="NEEDS_HUMAN_REVIEW",
            review_reason="the patch did not verify",
            latency_ms=3500,
        ),
    ]
    evaluation = _evaluation(fixtures=[IDOR, BENIGN], records=records)
    config = _config()

    markdown = render_markdown(evaluation, config)

    assert DISCLAIMER in markdown
    assert "Fourteen self-written fixtures do not support a general detection rate" in markdown
    assert "- **Model:** `test/model`" in markdown
    assert "- **Date:** 2026-12-26 (UTC)" in markdown
    assert "- **Commit:** `abc123`" in markdown
    assert "| Latency p50, completed runs (s) | 2.500 |" in markdown
    assert "| Latency p95, completed runs (s) | 3.400 |" in markdown
    assert "| Latency p50, degraded runs (s) | n/a |" in markdown
    assert "| Latency p95, degraded runs (s) | n/a |" in markdown
    assert "| p50 completed (s) | p95 completed (s) |" in markdown
    assert "p50 degraded (s) | p95 degraded (s) |" in markdown
    assert "| Cost per run (mean, USD) | $0.002667 |" in markdown
    assert "### Failures and deviations" in markdown
    assert "the patch did not verify" in markdown
    assert "| idor-invoice |" in markdown and "| benign-echo |" in markdown


def test_the_table_shows_completed_and_degraded_latency_separately() -> None:
    records = [
        _record("idor-invoice", latency_ms=1000),
        _record("idor-invoice", run=2, latency_ms=3000),
        _record(
            "idor-invoice",
            run=3,
            verdict="ERROR_DEGRADED",
            degraded_reason="SCAN_TIMEOUT",
            latency_ms=500,
        ),
    ]
    evaluation = _evaluation(fixtures=[IDOR], records=records)

    markdown = render_markdown(evaluation, _config())

    assert "| Latency p50, completed runs (s) | 2.000 |" in markdown
    assert "| Latency p95, completed runs (s) | 2.900 |" in markdown
    assert "| Latency p50, degraded runs (s) | 0.500 |" in markdown
    assert "| Latency p95, degraded runs (s) | 0.500 |" in markdown


def test_the_table_says_when_the_cost_limit_stopped_the_run() -> None:
    evaluation = _evaluation(fixtures=[IDOR], records=[_record("idor-invoice")], stopped=True)

    markdown = render_markdown(evaluation, _config())

    assert "**Stopped at the cost limit.**" in markdown
    assert "stopped at the limit: yes" in markdown


def test_an_unknown_cost_stop_does_not_claim_the_cost_limit_was_reached() -> None:
    evaluation = _evaluation(
        fixtures=[IDOR],
        records=[_record("idor-invoice", cost_usd=None)],
        stopped_unknown=True,
    )

    markdown = render_markdown(evaluation, _config())

    assert "**Stopped at an unknown cost.**" in markdown
    assert "**Stopped at the cost limit.**" not in markdown
    assert "stopped at the limit: no" in markdown


def test_the_results_are_written_as_json_and_markdown(tmp_path: Path) -> None:
    records = [_record("idor-invoice"), _record("benign-echo", vuln_class=None)]
    evaluation = _evaluation(fixtures=[IDOR, BENIGN], records=records)
    config = _config(results_dir=tmp_path)
    markdown = render_markdown(evaluation, config)

    json_path, md_path = write_results(tmp_path, evaluation, config, markdown)

    assert json_path == tmp_path / RESULTS_JSON
    assert md_path == tmp_path / RESULTS_MD
    assert md_path.read_text(encoding="utf-8") == markdown
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["model"] == "test/model"
    assert payload["date"] == "2026-12-26"
    assert payload["commit"] == "abc123"
    assert len(payload["runs"]) == 2
    assert payload["runs"][0]["fixture_id"] == "idor-invoice"
    assert payload["total"]["runs"] == 2
    assert payload["pricing"]["input_usd_per_mtok"] == 1.0


def test_the_benchmark_document_gets_the_generated_block(tmp_path: Path) -> None:
    doc = tmp_path / "benchmark.md"
    doc.write_text(
        f"# Benchmarks\n\nkeep this\n\n{EVAL_TABLE_START}\nold\n{EVAL_TABLE_END}\n\nkeep too\n",
        encoding="utf-8",
    )

    path = update_benchmark_doc("# New table\n\n| a | b |\n| --- | --- |\n| 1 | 2 |", doc)

    assert path == doc
    assert doc.read_text(encoding="utf-8") == (
        f"# Benchmarks\n\nkeep this\n\n{EVAL_TABLE_START}\n"
        "# New table\n\n| a | b |\n| --- | --- |\n| 1 | 2 |\n"
        f"{EVAL_TABLE_END}\n\nkeep too\n"
    )


def test_the_benchmark_document_without_markers_is_not_overwritten(tmp_path: Path) -> None:
    doc = tmp_path / "benchmark.md"
    original = "# Benchmarks\n\nno markers here\n"
    doc.write_text(original, encoding="utf-8")

    with pytest.raises(EvalConfigError, match="block"):
        update_benchmark_doc("table", doc)

    assert doc.read_text(encoding="utf-8") == original


def test_the_published_benchmark_has_the_evaluation_block() -> None:
    text = BENCHMARK_DOC.read_text(encoding="utf-8")

    assert EVAL_TABLE_START in text and EVAL_TABLE_END in text
    assert text.count(EVAL_TABLE_START) == 1
    assert text.count(EVAL_TABLE_END) == 1
    assert text.index(EVAL_TABLE_START) < text.index(EVAL_TABLE_END)


def test_default_cost_limit_can_be_overridden() -> None:
    settings = Settings(_env_file=None, llm_model="test/model")

    config = load_config(settings, {**PRICES, MAX_COST_ENV: "0.25"})

    assert config.max_cost_usd == 0.25
    assert config.runs_per_fixture == RUNS_PER_FIXTURE


def _evaluation(
    *,
    fixtures: list,
    records: list[RunRecord],
    stopped: bool = False,
    stopped_unknown: bool = False,
) -> Evaluation:
    per_fixture = {fixture.spec.id: [] for fixture in fixtures}
    for record in records:
        per_fixture.setdefault(record.fixture_id, []).append(record)
    summaries = tuple(
        summarize(
            per_fixture.get(fixture.spec.id, []),
            fixture_id=fixture.spec.id,
            vulnerable=fixture.spec.vuln_class is not None,
            expected_verdict=fixture.spec.expected_verdict,
        )
        for fixture in fixtures
    )
    total = summarize(records)
    models = tuple(sorted({record.model for record in records if record.model}))
    return Evaluation(
        records=tuple(records),
        fixtures=summaries,
        total=total,
        stopped_at_cost_limit=stopped,
        stopped_at_unknown_cost=stopped_unknown,
        spent_usd=total.cost_usd or 0.0,
        cost_complete=all(record.cost_usd is not None for record in records),
        models=models,
        execution_modes=("LIVE_DOCKER_SANDBOX",),
    )


def test_the_payload_is_json_serializable() -> None:
    evaluation = _evaluation(fixtures=[IDOR], records=[_record("idor-invoice")])

    payload = evaluation_payload(evaluation, _config())

    assert json.loads(json.dumps(payload))["total"]["detected"] == 1
