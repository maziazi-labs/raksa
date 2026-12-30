"""Measure the whole Flow 2 pipeline with a real language model and a real sandbox.

The live test in ``test_full_pipeline.py`` runs ``run_gate`` on every fixture,
``RUNS_PER_FIXTURE`` times, and writes two files under ``results/``:

* ``live_eval.json``: every run, with its verdict, expected verdict, latency,
  model, tokens and cost.
* ``live_eval.md``: the summary table, the per-fixture table and every failure.

The evaluation stops before the next run when the cost already spent reaches
``RAKSA_EVAL_MAX_COST_USD``. Prices come from
``RAKSA_EVAL_INPUT_USD_PER_MTOK`` and ``RAKSA_EVAL_OUTPUT_USD_PER_MTOK``; when
both are unset and the provider is OpenRouter, the prices are read from the
provider's public model list for ``RAKSA_LLM_MODEL``.

It is started by hand only:

    uv run --env-file .env pytest tests/e2e_eval -m live
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Protocol, TypeVar, cast

from raksa_core.fixtures import Fixture
from raksa_core.schemas import Contract, ScanResponse
from raksa_core.settings import Settings

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURES_DIR: Final = REPO_ROOT / "fixtures"
DEFAULT_RESULTS_DIR: Final = Path(__file__).resolve().parent / "results"
RESULTS_JSON: Final = "live_eval.json"
RESULTS_MD: Final = "live_eval.md"

RUNS_PER_FIXTURE: Final = 5
"""Every fixture runs at least this many times. One run says little about an LLM."""

DEFAULT_MAX_COST_USD: Final = 5.0
"""The default cost limit of one evaluation run, in US dollars."""

RUNS_ENV: Final = "RAKSA_EVAL_RUNS"
MAX_COST_ENV: Final = "RAKSA_EVAL_MAX_COST_USD"
INPUT_PRICE_ENV: Final = "RAKSA_EVAL_INPUT_USD_PER_MTOK"
OUTPUT_PRICE_ENV: Final = "RAKSA_EVAL_OUTPUT_USD_PER_MTOK"
RESULTS_DIR_ENV: Final = "RAKSA_EVAL_RESULTS_DIR"

BENCHMARK_DOC: Final = REPO_ROOT / "docs" / "public" / "benchmark.md"
"""The published benchmark page. The live test replaces the block between the markers."""

EVAL_TABLE_START: Final = "<!-- e2e-eval:start -->"
EVAL_TABLE_END: Final = "<!-- e2e-eval:end -->"

CONFIRMED_VERDICTS: Final[frozenset[str]] = frozenset(
    {"BLOCKED_EXPLOIT_CONFIRMED", "PATCHED_VERIFIED", "NEEDS_HUMAN_REVIEW"}
)
"""The verdicts that mean the pipeline confirmed an exploit for this run."""

DISCLAIMER: Final = (
    "These are 14 self-written fixtures. Fourteen self-written fixtures do not support "
    "a general detection rate: the table measures Raksa on these fixtures only, not on "
    "real-world code."
)


class EvalConfigError(ValueError):
    """The evaluation cannot start with the current settings or environment."""


@dataclass(frozen=True, slots=True)
class TokenPricing:
    """Price of a model in US dollars per million input and output tokens."""

    input_usd_per_mtok: float
    output_usd_per_mtok: float

    def cost(self, input_tokens: int | None, output_tokens: int | None) -> float | None:
        if input_tokens is None or output_tokens is None:
            return None
        return (
            input_tokens * self.input_usd_per_mtok + output_tokens * self.output_usd_per_mtok
        ) / 1_000_000

    def to_dict(self) -> dict[str, float]:
        return {
            "input_usd_per_mtok": self.input_usd_per_mtok,
            "output_usd_per_mtok": self.output_usd_per_mtok,
        }


@dataclass(frozen=True, slots=True)
class EvalConfig:
    """Everything one evaluation run needs besides the model and the sandbox."""

    runs_per_fixture: int
    max_cost_usd: float
    results_dir: Path
    pricing: TokenPricing
    model: str
    fallback_model: str
    date: str
    commit: str


@dataclass(frozen=True, slots=True)
class RunRecord:
    """One full-pipeline run of one fixture. It holds no canary value."""

    fixture_id: str
    run: int
    vuln_class: str | None
    expected_verdict: str
    verdict: str | None
    status: str
    degraded_reason: str | None
    review_reason: str | None
    execution_mode: str | None
    latency_ms: int
    model: str | None
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: float | None

    @property
    def vulnerable(self) -> bool:
        """Whether ``fixture.yaml`` declares a vulnerability class."""
        return self.vuln_class is not None

    @property
    def detected(self) -> bool:
        """A vulnerable fixture whose run confirmed an exploit."""
        return self.vulnerable and self.verdict in CONFIRMED_VERDICTS

    @property
    def false_positive(self) -> bool:
        """A benign fixture whose run confirmed an exploit anyway."""
        return not self.vulnerable and self.verdict in CONFIRMED_VERDICTS

    @property
    def patch_verified(self) -> bool:
        """A run whose patch was verified in a fresh sandbox."""
        return self.verdict == "PATCHED_VERIFIED"

    @property
    def degraded(self) -> bool:
        """A run that ended as ``ERROR_DEGRADED`` instead of a completed verdict."""
        return self.verdict == "ERROR_DEGRADED" or self.degraded_reason is not None

    @property
    def expected(self) -> bool:
        """Whether the run returned the verdict ``fixture.yaml`` declares."""
        return self.verdict == self.expected_verdict and self.status == "COMPLETED"

    @property
    def failure(self) -> str | None:
        """Why the run missed its expected verdict, or None when it did not."""
        if self.expected:
            return None
        detail = self.degraded_reason or self.review_reason or self.status
        return (
            f"expected {self.expected_verdict}, got {self.verdict or 'no verdict'} "
            f"({self.status}): {detail}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "fixture_id": self.fixture_id,
            "run": self.run,
            "vuln_class": self.vuln_class,
            "vulnerable": self.vulnerable,
            "expected_verdict": self.expected_verdict,
            "verdict": self.verdict,
            "status": self.status,
            "expected": self.expected,
            "detected": self.detected,
            "false_positive": self.false_positive,
            "patch_verified": self.patch_verified,
            "degraded": self.degraded,
            "degraded_reason": self.degraded_reason,
            "review_reason": self.review_reason,
            "failure": self.failure,
            "execution_mode": self.execution_mode,
            "latency_ms": self.latency_ms,
            "model": self.model,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": self.cost_usd,
        }


@dataclass(frozen=True, slots=True)
class Summary:
    """Totals over a group of runs, either one fixture or the whole evaluation."""

    fixture_id: str
    vulnerable: bool | None
    expected_verdict: str | None
    runs: int
    vulnerable_runs: int
    benign_runs: int
    completed_runs: int
    degraded_runs: int
    detected: int
    false_positives: int
    patches_verified: int
    expected_hits: int
    failures: int
    completed_p50_ms: float | None
    completed_p95_ms: float | None
    degraded_p50_ms: float | None
    degraded_p95_ms: float | None
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fixture_id": self.fixture_id,
            "vulnerable": self.vulnerable,
            "expected_verdict": self.expected_verdict,
            "runs": self.runs,
            "vulnerable_runs": self.vulnerable_runs,
            "benign_runs": self.benign_runs,
            "completed_runs": self.completed_runs,
            "degraded_runs": self.degraded_runs,
            "detected": self.detected,
            "false_positives": self.false_positives,
            "patches_verified": self.patches_verified,
            "expected_hits": self.expected_hits,
            "failures": self.failures,
            "completed_p50_ms": self.completed_p50_ms,
            "completed_p95_ms": self.completed_p95_ms,
            "degraded_p50_ms": self.degraded_p50_ms,
            "degraded_p95_ms": self.degraded_p95_ms,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": self.cost_usd,
        }


@dataclass(frozen=True, slots=True)
class Evaluation:
    """The runs of one evaluation, with every fixture summary in input order."""

    records: tuple[RunRecord, ...]
    fixtures: tuple[Summary, ...]
    total: Summary
    stopped_at_cost_limit: bool
    stopped_at_unknown_cost: bool
    spent_usd: float
    cost_complete: bool
    models: tuple[str, ...]
    execution_modes: tuple[str, ...]


# --- the provider client --------------------------------------------------------------

ContractT = TypeVar("ContractT", bound=Contract)


class StructuredLLM(Protocol):
    """The part of :class:`raksa_core.llm_client.StructuredLLM` the wrapper needs."""

    async def complete(self, *, system: str, user: str, response_model: type[ContractT]) -> Any: ...


class CountingLLM:
    """A ``StructuredLLM`` that remembers every completion of one run.

    ``run_gate`` records one ``StageTrace`` per stage and a second patch attempt
    overwrites the first, so summing the final traces would undercount a retry.
    Wrapping the client counts every call instead, including repair retries and
    the fallback model.
    """

    def __init__(self, inner: StructuredLLM) -> None:
        self._inner = inner
        self.completions: list[Any] = []

    async def complete(self, *, system: str, user: str, response_model: type[ContractT]) -> Any:
        completion = await self._inner.complete(
            system=system, user=user, response_model=response_model
        )
        self.completions.append(completion)
        return completion

    @property
    def models(self) -> tuple[str, ...]:
        """The distinct models that answered, in order, without repeats."""
        return tuple(dict.fromkeys(c.model for c in self.completions if c.model))

    @property
    def input_tokens(self) -> int | None:
        return _sum_completion_field(self.completions, "input_tokens")

    @property
    def output_tokens(self) -> int | None:
        return _sum_completion_field(self.completions, "output_tokens")

    def cost(self, pricing: TokenPricing) -> float | None:
        """The cost of every call, or None when a call did not report its usage."""
        costs = [
            pricing.cost(completion.input_tokens, completion.output_tokens)
            for completion in self.completions
        ]
        if any(cost is None for cost in costs):
            return None
        return sum(cost for cost in costs if cost is not None)


def _sum_completion_field(completions: Sequence[Any], name: str) -> int | None:
    values = [getattr(completion, name, None) for completion in completions]
    if any(value is None for value in values):
        return None
    return sum(int(value) for value in values)


# --- settings and prices --------------------------------------------------------------

Fetcher = Callable[[str], Any]


def refusal_on_pull_request(environ: Mapping[str, str]) -> str | None:
    """Why the evaluation must not run on a pull request, or None."""
    event = environ.get("GITHUB_EVENT_NAME", "")
    if event in {"pull_request", "pull_request_target"}:
        return (
            "tests/e2e_eval calls a paid language model and a real sandbox; "
            "run it by hand, never on a pull request"
        )
    return None


def resolve_pricing(
    settings: Settings, environ: Mapping[str, str], *, fetch: Fetcher | None = None
) -> TokenPricing:
    """Prices per million tokens, from the environment or from OpenRouter."""
    input_price = environ.get(INPUT_PRICE_ENV, "").strip()
    output_price = environ.get(OUTPUT_PRICE_ENV, "").strip()
    if input_price or output_price:
        if not (input_price and output_price):
            raise EvalConfigError(f"set both {INPUT_PRICE_ENV} and {OUTPUT_PRICE_ENV}, or neither")
        return TokenPricing(
            input_usd_per_mtok=_parse_money(input_price, INPUT_PRICE_ENV),
            output_usd_per_mtok=_parse_money(output_price, OUTPUT_PRICE_ENV),
        )
    if "openrouter.ai" in settings.llm_base_url and settings.llm_model:
        return _openrouter_pricing(settings.llm_base_url, settings.llm_model, fetch=fetch)
    raise EvalConfigError(
        f"set {INPUT_PRICE_ENV} and {OUTPUT_PRICE_ENV} to the provider price in USD "
        "per million tokens; they are needed for the cost column and the cost limit"
    )


def _openrouter_pricing(base_url: str, model: str, *, fetch: Fetcher | None = None) -> TokenPricing:
    url = base_url.rstrip("/") + "/models"
    try:
        payload = (fetch or _get_json)(url)
    except Exception as error:
        raise EvalConfigError(
            f"could not read the price of {model!r} from {url}: {error}. "
            f"Set {INPUT_PRICE_ENV} and {OUTPUT_PRICE_ENV} instead."
        ) from None
    rows = payload.get("data") if isinstance(payload, dict) else None
    for row in rows or []:
        if isinstance(row, dict) and row.get("id") == model:
            pricing = row.get("pricing")
            if isinstance(pricing, dict):
                try:
                    return TokenPricing(
                        input_usd_per_mtok=float(pricing["prompt"]) * 1_000_000,
                        output_usd_per_mtok=float(pricing["completion"]) * 1_000_000,
                    )
                except (KeyError, TypeError, ValueError):
                    break
    raise EvalConfigError(
        f"the provider list at {url} has no price for {model!r}; "
        f"set {INPUT_PRICE_ENV} and {OUTPUT_PRICE_ENV} instead"
    )


def _get_json(url: str) -> Any:
    import httpx

    response = httpx.get(url, timeout=10.0)
    response.raise_for_status()
    return response.json()


def _parse_money(value: str, name: str) -> float:
    try:
        parsed = float(value)
    except ValueError:
        raise EvalConfigError(f"{name} must be a number, got {value!r}") from None
    if parsed < 0:
        raise EvalConfigError(f"{name} must not be negative, got {value!r}")
    return parsed


def load_config(settings: Settings, environ: Mapping[str, str] | None = None) -> EvalConfig:
    """Read the evaluation settings. Every bad value is an error, never a default."""
    env = os.environ if environ is None else environ
    if not settings.llm_model:
        raise EvalConfigError("RAKSA_LLM_MODEL is not set; the evaluation needs a real model")
    runs = _int_env(env, RUNS_ENV, RUNS_PER_FIXTURE)
    if runs < RUNS_PER_FIXTURE:
        raise EvalConfigError(
            f"{RUNS_ENV} must be at least {RUNS_PER_FIXTURE} (one run says little "
            f"about an LLM), got {runs}"
        )
    max_cost = _float_env(env, MAX_COST_ENV, DEFAULT_MAX_COST_USD)
    if max_cost <= 0:
        raise EvalConfigError(f"{MAX_COST_ENV} must be greater than zero, got {max_cost}")
    results_dir_text = env.get(RESULTS_DIR_ENV, "").strip()
    return EvalConfig(
        runs_per_fixture=runs,
        max_cost_usd=max_cost,
        results_dir=Path(results_dir_text) if results_dir_text else DEFAULT_RESULTS_DIR,
        pricing=resolve_pricing(settings, env),
        model=settings.llm_model,
        fallback_model=settings.fallback_model,
        date=datetime.now(UTC).strftime("%Y-%m-%d"),
        commit=git_commit(),
    )


def _int_env(environ: Mapping[str, str], name: str, default: int) -> int:
    raw = environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise EvalConfigError(f"{name} must be an integer, got {raw!r}") from None


def _float_env(environ: Mapping[str, str], name: str, default: float) -> float:
    raw = environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        raise EvalConfigError(f"{name} must be a number, got {raw!r}") from None


def git_commit(root: Path = REPO_ROOT) -> str:
    """The full SHA of the checked-out commit, or ``unknown``."""
    try:
        done = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return done.stdout.strip() or "unknown"


# --- the real pipeline ----------------------------------------------------------------


def docker_available() -> bool:
    """Whether the local Docker daemon answers."""
    docker = shutil.which("docker")
    if docker is None:
        return False
    try:
        done = subprocess.run(  # noqa: S603
            [docker, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def docker_image_error(image: str) -> str | None:
    """Why the local sandbox image cannot start, or None when it is present."""
    docker = shutil.which("docker")
    if docker is None:
        return "the docker CLI is not on this machine"
    done = subprocess.run(  # noqa: S603
        [docker, "image", "inspect", image],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode == 0:
        return None
    return (
        f"the image {image!r} is not on this machine; build it with "
        f"`docker build -f raksa_core/sandbox/docker.Dockerfile -t {image} "
        "raksa_core/sandbox`"
    )


def build_llm(settings: Settings) -> StructuredLLM:
    """The real OpenAI-compatible client."""
    from raksa_core.llm_client import OpenAICompatibleLLM

    return cast(StructuredLLM, OpenAICompatibleLLM(settings))


def build_runners(settings: Settings) -> list[Any]:
    """The sandbox runners to try, in order, like ``raksa gate`` builds them."""
    from raksa_core.sandbox.daytona_factory import DaytonaV0Factory
    from raksa_core.sandbox.daytona_runner import DaytonaRunner
    from raksa_core.sandbox.docker_runner import DEFAULT_IMAGE, DockerRunner
    from raksa_core.sandbox.selection import DAYTONA_MODE, DOCKER_MODE, select_runner

    selection = select_runner(settings, docker_available)
    runners: list[Any] = []
    for mode in selection.candidates:
        if mode == DAYTONA_MODE:
            runners.append(
                DaytonaRunner(
                    DaytonaV0Factory(settings),
                    scan_timeout=settings.total_scan_timeout_seconds,
                )
            )
        elif mode == DOCKER_MODE:
            problem = docker_image_error(DEFAULT_IMAGE)
            if problem is not None:
                raise EvalConfigError(problem)
            runners.append(DockerRunner())
    if not runners:
        reasons = "; ".join(f"{mode}: {reason}" for mode, reason in selection.skipped)
        raise EvalConfigError(f"no sandbox runner is available ({reasons})")
    return runners


def owner_read_for(fixture: Fixture) -> Any:
    """Tenant B's read of the same route, for the positive control of IDOR."""
    from raksa_core.schemas import HttpRequestSpec
    from raksa_core.verifier import OwnerRead

    spec = fixture.spec
    if not spec.tenant_b_headers:
        return None
    for attack in spec.attack_plan.attacks:
        if attack.vuln_class == "idor":
            read = HttpRequestSpec(
                method=attack.method,
                path=attack.path,
                headers=dict(spec.tenant_b_headers),
                query=dict(attack.query),
                body=attack.body,
            )
            return OwnerRead(request=read, canary_type=attack.target_canary_type)
    return None


def build_record(
    fixture: Fixture,
    run: int,
    response: ScanResponse,
    latency_ms: int,
    counting: CountingLLM,
    pricing: TokenPricing,
) -> RunRecord:
    """One run as a record, with the usage of every model call that ran."""
    spec = fixture.spec
    models = counting.models
    return RunRecord(
        fixture_id=spec.id,
        run=run,
        vuln_class=spec.vuln_class,
        expected_verdict=spec.expected_verdict,
        verdict=response.verdict,
        status=response.status,
        degraded_reason=response.degraded_reason,
        review_reason=response.review_reason,
        execution_mode=response.execution_mode,
        latency_ms=latency_ms,
        model=", ".join(models) if models else None,
        input_tokens=counting.input_tokens,
        output_tokens=counting.output_tokens,
        cost_usd=counting.cost(pricing),
    )


def live_run_once(
    *,
    llm: StructuredLLM,
    runners: Sequence[Any],
    settings: Settings,
    ledger_path: Path,
    pricing: TokenPricing,
) -> Callable[[Fixture, int], Awaitable[RunRecord]]:
    """A coroutine that runs the whole pipeline once on one fixture."""
    from raksa_core.ledger import SqliteLedgerStore
    from raksa_core.orchestrator import run_gate
    from raksa_core.redaction import Redactor

    async def run_once(fixture: Fixture, run: int) -> RunRecord:
        counting = CountingLLM(llm)
        ledger = SqliteLedgerStore(ledger_path, redactor=Redactor())
        started = time.perf_counter()
        response = await run_gate(
            fixture.bundle,
            llm=counting,  # type: ignore[arg-type]
            runners=runners,
            ledger=ledger,
            settings=settings,
            credentials=fixture.spec.tenant_a_headers,
            smoke_requests=fixture.spec.smoke_requests,
            owner_read=owner_read_for(fixture),
        )
        latency_ms = round((time.perf_counter() - started) * 1000)
        return build_record(fixture, run, response, latency_ms, counting, pricing)

    return run_once


# --- the run loop ---------------------------------------------------------------------

RunOnce = Callable[[Fixture, int], Awaitable[RunRecord]]


async def run_evaluation(
    fixtures: Sequence[Fixture], config: EvalConfig, run_once: RunOnce
) -> Evaluation:
    """Run every fixture ``config.runs_per_fixture`` times, in rounds.

    Rounds go over every fixture before the next run of any fixture, so a stop
    at the cost limit still leaves every fixture with the same number of runs
    (one less on the fixture where the limit was reached, at most). The cost
    check happens before each run: once the cost already spent reaches the
    limit, no further run starts.

    A run that did not report its token usage has an unknown cost, so it ends
    the evaluation too: a limit that cannot count a run is not enforced, and
    the report says that the run stopped with an unknown cost.
    """
    records: list[RunRecord] = []
    per_fixture: dict[str, list[RunRecord]] = {fixture.spec.id: [] for fixture in fixtures}
    spent = 0.0
    at_limit = False
    unknown_cost = False
    for run in range(1, config.runs_per_fixture + 1):
        for fixture in fixtures:
            if spent >= config.max_cost_usd:
                at_limit = True
                break
            if unknown_cost:
                break
            record = await run_once(fixture, run)
            records.append(record)
            per_fixture[fixture.spec.id].append(record)
            if record.cost_usd is None:
                unknown_cost = True
            else:
                spent += record.cost_usd
        if at_limit or unknown_cost:
            break
    summaries = tuple(
        summarize(
            per_fixture[fixture.spec.id],
            fixture_id=fixture.spec.id,
            vulnerable=fixture.spec.vuln_class is not None,
            expected_verdict=fixture.spec.expected_verdict,
        )
        for fixture in fixtures
    )
    models = tuple(sorted({part for record in records for part in _split_models(record.model)}))
    execution_modes = tuple(
        sorted({record.execution_mode for record in records if record.execution_mode})
    )
    return Evaluation(
        records=tuple(records),
        fixtures=summaries,
        total=summarize(records),
        stopped_at_cost_limit=at_limit,
        stopped_at_unknown_cost=unknown_cost,
        spent_usd=spent,
        cost_complete=not unknown_cost,
        models=models,
        execution_modes=execution_modes,
    )


def _split_models(model: str | None) -> tuple[str, ...]:
    if not model:
        return ()
    return tuple(part.strip() for part in model.split(",") if part.strip())


def summarize(
    records: Sequence[RunRecord],
    *,
    fixture_id: str = "all",
    vulnerable: bool | None = None,
    expected_verdict: str | None = None,
) -> Summary:
    """Count the outcomes and compute the latency and token totals.

    Latency is grouped apart: runs that ended as ``ERROR_DEGRADED`` (for
    example a scan cut by its timeout) have their own p50/p95, separate from
    the runs that reached a verdict.
    """
    completed = [record for record in records if not record.degraded]
    degraded = [record for record in records if record.degraded]
    return Summary(
        fixture_id=fixture_id,
        vulnerable=vulnerable,
        expected_verdict=expected_verdict,
        runs=len(records),
        vulnerable_runs=sum(1 for record in records if record.vulnerable),
        benign_runs=sum(1 for record in records if not record.vulnerable),
        completed_runs=len(completed),
        degraded_runs=len(degraded),
        detected=sum(1 for record in records if record.detected),
        false_positives=sum(1 for record in records if record.false_positive),
        patches_verified=sum(1 for record in records if record.patch_verified),
        expected_hits=sum(1 for record in records if record.expected),
        failures=sum(1 for record in records if not record.expected),
        completed_p50_ms=percentile_ms([record.latency_ms for record in completed], 0.50),
        completed_p95_ms=percentile_ms([record.latency_ms for record in completed], 0.95),
        degraded_p50_ms=percentile_ms([record.latency_ms for record in degraded], 0.50),
        degraded_p95_ms=percentile_ms([record.latency_ms for record in degraded], 0.95),
        input_tokens=_sum_tokens([record.input_tokens for record in records]),
        output_tokens=_sum_tokens([record.output_tokens for record in records]),
        cost_usd=_sum_costs([record.cost_usd for record in records]),
    )


def percentile_ms(values: Sequence[int], fraction: float) -> float | None:
    """Linear-interpolated percentile of latencies in milliseconds."""
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def _sum_tokens(values: Sequence[int | None]) -> int | None:
    if not values or any(value is None for value in values):
        return None
    return sum(value for value in values if value is not None)


def _sum_costs(values: Sequence[float | None]) -> float | None:
    if not values or any(value is None for value in values):
        return None
    return sum(value for value in values if value is not None)


# --- the table ------------------------------------------------------------------------


def render_markdown(evaluation: Evaluation, config: EvalConfig) -> str:
    """The Markdown report: metadata, summary, per-fixture table and failures."""
    lines: list[str] = [
        "## Live results",
        "",
        "The whole pipeline (`run_gate`) ran on every fixture in `fixtures/` with a real "
        f"language model and a real sandbox, {config.runs_per_fixture} times per fixture.",
        "",
        f"- **Model:** `{config.model}`"
        + (f" (fallback: `{config.fallback_model}`)" if config.fallback_model else ""),
        f"- **Date:** {config.date} (UTC)",
        f"- **Commit:** `{config.commit}`",
        f"- **Runs per fixture:** {config.runs_per_fixture}",
        f"- **Cost limit:** ${config.max_cost_usd:.2f} USD "
        f"(spent {_money(evaluation.spent_usd)}; stopped at the limit: "
        f"{'yes' if evaluation.stopped_at_cost_limit else 'no'})",
        f"- **Sandbox:** {_code_list(evaluation.execution_modes)}",
        f"- **Models that answered:** {_code_list(evaluation.models)}",
        f"- **Raw results:** `{_display_path(config.results_dir / RESULTS_JSON)}` "
        "(local, git-ignored; attach it to the pull request)",
        "",
        f"> **{DISCLAIMER}**",
        "",
    ]
    if evaluation.stopped_at_cost_limit:
        lines += [
            "**Stopped at the cost limit.** The remaining runs were not started; the table "
            "covers only the runs that completed.",
            "",
        ]
    if evaluation.stopped_at_unknown_cost:
        lines += [
            "**Stopped at an unknown cost.** A run did not report its token usage, so its "
            "cost is unknown and the cost limit could not count it; the remaining runs were "
            "not started.",
            "",
        ]
    if not evaluation.cost_complete:
        lines += [
            "**Incomplete token usage.** At least one run did not report its token usage, so "
            "its cost is unknown and the totals below leave it out.",
            "",
        ]

    total = evaluation.total
    lines += [
        "### Summary",
        "",
        "| Measure | Value |",
        "| --- | ---: |",
        f"| Runs | {total.runs} |",
        f"| Completed runs | {total.completed_runs} |",
        f"| Degraded runs | {total.degraded_runs} |",
        f"| Detection rate (vulnerable fixtures) | "
        f"{_rate(total.detected, total.vulnerable_runs)} |",
        f"| False positives (benign fixtures) | "
        f"{_rate(total.false_positives, total.benign_runs)} |",
        f"| Verified patches (vulnerable fixtures) | "
        f"{_rate(total.patches_verified, total.vulnerable_runs)} |",
        f"| Latency p50, completed runs (s) | {_seconds(total.completed_p50_ms)} |",
        f"| Latency p95, completed runs (s) | {_seconds(total.completed_p95_ms)} |",
        f"| Latency p50, degraded runs (s) | {_seconds(total.degraded_p50_ms)} |",
        f"| Latency p95, degraded runs (s) | {_seconds(total.degraded_p95_ms)} |",
        f"| Input tokens per run (mean) | {_mean(total.input_tokens, total.runs)} |",
        f"| Output tokens per run (mean) | {_mean(total.output_tokens, total.runs)} |",
        f"| Tokens per run (mean) | "
        f"{_mean(_both(total.input_tokens, total.output_tokens), total.runs)} |",
        f"| Cost per run (mean, USD) | {_mean_money(total.cost_usd, total.runs)} |",
        f"| Cost total (USD) | {_money(total.cost_usd)} |",
        f"| Runs that missed the expected verdict | {total.failures}/{total.runs} |",
        "",
        "### Per fixture",
        "",
        "| Fixture | Kind | Expected | Runs | Completed | Degraded | Detected | "
        "False positives | Patches verified | p50 completed (s) | p95 completed (s) | "
        "p50 degraded (s) | p95 degraded (s) | Input tokens | Output tokens | Cost (USD) |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: "
        "| ---: | ---: | ---: |",
    ]
    for summary in evaluation.fixtures:
        vulnerable = summary.vulnerable is True
        kind = "vulnerable" if vulnerable else "benign" if summary.vulnerable is False else "—"
        lines.append(
            "| "
            + " | ".join(
                [
                    summary.fixture_id,
                    kind,
                    f"`{summary.expected_verdict or '—'}`",
                    str(summary.runs),
                    str(summary.completed_runs),
                    str(summary.degraded_runs),
                    _rate(summary.detected, summary.vulnerable_runs) if vulnerable else "—",
                    _rate(summary.false_positives, summary.benign_runs) if not vulnerable else "—",
                    _rate(summary.patches_verified, summary.vulnerable_runs) if vulnerable else "—",
                    _seconds(summary.completed_p50_ms),
                    _seconds(summary.completed_p95_ms),
                    _seconds(summary.degraded_p50_ms),
                    _seconds(summary.degraded_p95_ms),
                    _number(summary.input_tokens),
                    _number(summary.output_tokens),
                    _money(summary.cost_usd),
                ]
            )
            + " |"
        )

    lines += ["", "### Failures and deviations", ""]
    failed = [record for record in evaluation.records if not record.expected]
    if not failed:
        lines += [
            f"None: all {total.runs} runs returned the verdict `fixture.yaml` declares.",
            "",
        ]
    else:
        lines += [
            "Every run that did not return the verdict `fixture.yaml` declares, including "
            "degraded runs.",
            "",
            "| Fixture | Run | Expected | Verdict | Status | Detail |",
            "| --- | ---: | --- | --- | --- | --- |",
        ]
        for record in failed:
            lines.append(
                "| "
                + " | ".join(
                    [
                        record.fixture_id,
                        str(record.run),
                        f"`{record.expected_verdict}`",
                        f"`{record.verdict}`" if record.verdict else "—",
                        record.status,
                        _cell(record.failure or ""),
                    ]
                )
                + " |"
            )
        lines.append("")
    return "\n".join(lines)


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _code_list(values: Sequence[str]) -> str:
    if not values:
        return "—"
    return ", ".join(f"`{value}`" for value in values)


def _number(value: int | None) -> str:
    return "n/a" if value is None else str(value)


def _seconds(milliseconds: float | None) -> str:
    return "n/a" if milliseconds is None else f"{milliseconds / 1000:.3f}"


def _money(usd: float | None) -> str:
    return "n/a" if usd is None else f"${usd:.6f}"


def _mean(total: int | None, count: int) -> str:
    if total is None or count == 0:
        return "n/a"
    return f"{total / count:.1f}"


def _mean_money(total: float | None, count: int) -> str:
    if total is None or count == 0:
        return "n/a"
    return f"${total / count:.6f}"


def _both(left: int | None, right: int | None) -> int | None:
    if left is None or right is None:
        return None
    return left + right


def _rate(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "n/a (0 runs)"
    return f"{numerator}/{denominator} ({100.0 * numerator / denominator:.1f}%)"


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


# --- writing the results --------------------------------------------------------------


def evaluation_payload(evaluation: Evaluation, config: EvalConfig) -> dict[str, Any]:
    """The raw results: metadata, summaries and every run."""
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "model": config.model,
        "fallback_model": config.fallback_model or None,
        "date": config.date,
        "commit": config.commit,
        "runs_per_fixture": config.runs_per_fixture,
        "max_cost_usd": config.max_cost_usd,
        "spent_usd": evaluation.spent_usd,
        "stopped_at_cost_limit": evaluation.stopped_at_cost_limit,
        "stopped_at_unknown_cost": evaluation.stopped_at_unknown_cost,
        "cost_complete": evaluation.cost_complete,
        "pricing": config.pricing.to_dict(),
        "models": list(evaluation.models),
        "execution_modes": list(evaluation.execution_modes),
        "total": evaluation.total.to_dict(),
        "fixtures": [summary.to_dict() for summary in evaluation.fixtures],
        "runs": [record.to_dict() for record in evaluation.records],
    }


def write_results(
    results_dir: Path,
    evaluation: Evaluation,
    config: EvalConfig,
    markdown: str,
) -> tuple[Path, Path]:
    """Write the raw JSON results and the Markdown table; return both paths."""
    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / RESULTS_JSON
    md_path = results_dir / RESULTS_MD
    payload = evaluation_payload(evaluation, config)
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(markdown, encoding="utf-8")
    return json_path, md_path


def update_benchmark_doc(markdown: str, path: Path = BENCHMARK_DOC) -> Path:
    """Replace the generated block of ``docs/public/benchmark.md`` with ``markdown``."""
    text = path.read_text(encoding="utf-8")
    start = text.rfind(EVAL_TABLE_START)
    end = text.rfind(EVAL_TABLE_END)
    if start == -1 or end == -1 or end < start:
        raise EvalConfigError(
            f"{path} has no {EVAL_TABLE_START} ... {EVAL_TABLE_END} block to write the "
            "evaluation table into"
        )
    updated = (
        text[: start + len(EVAL_TABLE_START)] + "\n" + markdown.strip("\n") + "\n" + text[end:]
    )
    if updated != text:
        path.write_text(updated, encoding="utf-8")
    return path
