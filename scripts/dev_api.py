"""Start the real API for dashboard development without an LLM key.

Recon, the Docker sandbox, the oracles and the verifier are the real ones. The
only fake is the model: it replays the attack plan of `idor-invoice` and one
patch written by hand. It binds to 127.0.0.1 only, so it never exposes a scan
endpoint to the network.

    uv run python scripts/dev_api.py --state patched

States, one for each result the UI must show:

* `patched`         PATCHED_VERIFIED after a real Docker scan.
* `patch-rejected`  NEEDS_HUMAN_REVIEW after a real Docker scan.
* `no-sandbox`      ERROR_DEGRADED with SANDBOX_UNAVAILABLE.
* `budget-used-up`  replay answer with the daily-budget note.
* `host-busy`       replay answer with the surge-concurrency note.

The recorded model lives here, never in `api/main.py`.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Final

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api import limits as limits_module  # noqa: E402
from api.limits import LimitsConfig  # noqa: E402
from api.main import create_app  # noqa: E402
from api.scans import ScanEngine  # noqa: E402
from raksa_core.fixtures import load_fixture  # noqa: E402
from raksa_core.ledger import SqliteLedgerStore  # noqa: E402
from raksa_core.llm_client import LLMCompletion  # noqa: E402
from raksa_core.redaction import Redactor  # noqa: E402
from raksa_core.sandbox.docker_runner import DockerRunner  # noqa: E402
from raksa_core.schemas import (  # noqa: E402
    AttackPlan,
    ImpactCard,
    PatchProposal,
    SearchReplaceEdit,
)
from raksa_core.settings import Settings  # noqa: E402

FIXTURE_ID: Final = "idor-invoice"
STATES: Final = (
    "patched",
    "patch-rejected",
    "no-sandbox",
    "budget-used-up",
    "host-busy",
)

FIXTURE = load_fixture(ROOT / "fixtures" / FIXTURE_ID)

_NOT_FOUND: Final = '        raise HTTPException(status_code=404, detail="invoice not found")\n'
_SEARCH: Final = "    if invoice is None:\n" + _NOT_FOUND
_FIXED: Final = '    if invoice is None or invoice["tenant"] != tenant:\n' + _NOT_FOUND
_REJECTED: Final = _SEARCH.replace("not found", "missing")


class RecordedLLM:
    """Replays the fixture's attack plan and one hand-written patch."""

    def __init__(self, replacement: str) -> None:
        card = ImpactCard(
            risk_plain_english="A user could read the invoice of another company.",
            sandbox_proof_summary="The exploit request read the invoice of tenant B.",
            why_fix_is_safe="The lookup only changes who may read an invoice.",
        )
        edit = SearchReplaceEdit(file_path="app.py", search=_SEARCH, replace=replacement)
        self._proposal = PatchProposal(edits=[edit], impact_card=card)

    async def complete(self, *, system: str, user: str, response_model: type[Any]) -> Any:
        output: Any = FIXTURE.spec.attack_plan if response_model is AttackPlan else self._proposal
        return LLMCompletion(
            output=output, model="recorded", latency_ms=0, input_tokens=None, output_tokens=None
        )


def _engine(settings: Settings, llm: Any, *, sandbox: bool = True) -> ScanEngine:
    """The real ledger and Docker runner, with the recorded model in place of the LLM."""
    directory = (
        Path(tempfile.mkdtemp(prefix="raksa-ledger-")) if settings.ledger_ephemeral else None
    )
    ledger_path = directory / "ledger.sqlite3" if directory is not None else settings.ledger_path
    ledger = SqliteLedgerStore(ledger_path, redactor=Redactor())
    runners = (DockerRunner(),) if sandbox and shutil.which("docker") is not None else ()
    return ScanEngine(llm, runners, ledger, directory)


def build_app(state: str) -> Any:
    """Build the API configured for one dashboard state."""
    if state not in STATES:
        raise ValueError(f"unknown state {state!r}; choose one of {', '.join(STATES)}")
    settings = Settings(
        _env_file=None,
        sandbox_preference="docker",
        max_patch_attempts=1,
        ledger_ephemeral=True,
    )
    if state == "no-sandbox":
        return create_app(
            settings=settings,
            engine=_engine(settings, RecordedLLM(_FIXED), sandbox=False),
        )
    replacement = _FIXED if state == "patched" else _REJECTED
    engine = _engine(settings, RecordedLLM(replacement))
    if state == "budget-used-up":
        return create_app(
            settings=settings,
            engine=engine,
            limits=LimitsConfig(daily_fixture_budget=0, daily_custom_budget=0),
        )
    if state == "host-busy":
        # The middleware treats `active_scans >= MAX_CONCURRENT_SCANS` as surge;
        # a threshold of zero shows that state without starting three scans.
        limits_module.MAX_CONCURRENT_SCANS = 0
        return create_app(settings=settings, engine=engine, limits=LimitsConfig())
    return create_app(settings=settings, engine=engine)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state", choices=STATES, default="patched")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    import uvicorn

    uvicorn.run(build_app(args.state), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
