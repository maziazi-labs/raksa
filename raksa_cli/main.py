"""Command-line entry point.

A check that did not run exits with DEGRADED. A security gate must never report
success for a check it did not run.

Every import of the core is done inside the command that uses it, so a cold
`raksa check` pays only for recon and `raksa version` pays almost nothing.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, NoReturn, cast

import typer

from raksa_core.logging import configure_logging

if TYPE_CHECKING:
    import subprocess  # nosec B404

    from raksa_core.fixtures import FixtureSpec
    from raksa_core.llm_client import StructuredLLM
    from raksa_core.redaction import Redactor
    from raksa_core.sandbox.base import SandboxRunner
    from raksa_core.schemas import (
        DependencyCheckResult,
        HttpRequestSpec,
        ScanResponse,
        StageTrace,
        StaticScanResult,
        TargetBundle,
    )
    from raksa_core.settings import Settings
    from raksa_core.verifier import OwnerRead

app = typer.Typer(
    name="raksa",
    help="Security gate for Python FastAPI services.",
    no_args_is_help=True,
    add_completion=False,
)

EXAMPLES = ("idor-invoice", "sqli-search", "benign-admin-route")
"""The built-in example targets bundled as package data."""

ledger_app = typer.Typer(help="Inspect the audit ledger.", no_args_is_help=True)
app.add_typer(ledger_app, name="ledger")

# Install the redacting logging pipeline before any command emits.
configure_logging()


class _TraceWatcher(logging.Handler):
    """Notice when a recon part failed or a Python file could not be parsed.

    Filenames come from the log arguments, so a name containing spaces is
    reported whole.
    """

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.failed = False
        self.unchecked: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        template = record.msg if isinstance(record.msg, str) else ""
        if template.startswith("recon part "):
            self.failed = True
        elif (
            isinstance(record.args, tuple)
            and record.args
            and (
                template.startswith("cannot parse %s")
                or (record.name == "raksa.core.recon" and template.startswith("syntax error in %s"))
            )
        ):
            # Read the name from the log arguments, not from the formatted
            # text: a file name may contain spaces.
            self._note_unchecked(str(record.args[0]))

    def _note_unchecked(self, name: str) -> None:
        if name.endswith(".py") and name not in self.unchecked:
            self.unchecked.append(name)


def scan_bundle(bundle: TargetBundle) -> StaticScanResult:
    """Run the static recon. The recon modules are imported on the first call."""
    from raksa_core.ast_recon import scan_bundle as _scan_bundle

    return _scan_bundle(bundle)


async def _check_dependencies(manifest: Path) -> DependencyCheckResult:
    """Check a manifest against PyPI. The recon modules are imported on the first call."""
    from raksa_core.ast_recon import check_dependencies

    return await check_dependencies(manifest)


def get_settings() -> Settings:
    """The settings of a run, imported on the first call."""
    from raksa_core.settings import get_settings as _get_settings

    return _get_settings()


@app.command()
def version() -> None:
    """Print the installed version."""
    from raksa_core import __version__

    typer.echo(__version__)


@app.command()
def check(
    path: Annotated[
        Path | None, typer.Argument(exists=True, help="File or directory to check.")
    ] = None,
    example: Annotated[
        str | None,
        typer.Option("--example", help="Check a built-in example without cloning the repo."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    fast: Annotated[
        bool,
        typer.Option("--fast", hidden=True, help="Deprecated: check is already fast."),
    ] = False,
) -> None:
    """Run the fast, read-only static checks (Flow 1)."""
    import asyncio
    from contextlib import ExitStack
    from importlib.resources import as_file, files

    from raksa_cli.exit_codes import BLOCK, DEGRADED, PASS
    from raksa_cli.render import plain, render_check, render_check_json
    from raksa_core.deps.manifest import ManifestError
    from raksa_core.loader import LoaderError, load_target
    from raksa_core.logging import get_logger
    from raksa_core.schemas import StaticScanResult

    if example is not None and path is not None:
        raise typer.BadParameter("cannot be combined with a path", param_hint="--example")
    if example is None and path is None:
        raise typer.BadParameter("give a path or --example", param_hint="path")
    if example is not None and example not in EXAMPLES:
        raise typer.BadParameter(
            f"unknown example {example!r}; valid examples: {', '.join(EXAMPLES)}",
            param_hint="--example",
        )
    with ExitStack() as resources:
        if example is not None:
            path = resources.enter_context(as_file(files("fixtures").joinpath(example)))
        path = cast("Path", path)
        scan = StaticScanResult()
        trace = _TraceWatcher()
        if not _is_manifest(path):
            try:
                bundle = load_target(path)
            except (LoaderError, OSError, ValueError) as error:
                typer.echo(f"raksa check: {plain(str(error))}", err=True)
                raise typer.Exit(DEGRADED) from None
            logger = get_logger("core.recon")
            logger.addHandler(trace)
            try:
                scan = scan_bundle(bundle)
            finally:
                logger.removeHandler(trace)

        manifest = path if path.is_dir() or _is_manifest(path) else path.parent
        try:
            dependencies = asyncio.run(_check_dependencies(manifest))
        except (ManifestError, OSError, ValueError) as error:
            typer.echo(f"raksa check: dependency check failed: {plain(str(error))}", err=True)
            raise typer.Exit(DEGRADED) from None

        if trace.unchecked:
            typer.echo(f"raksa check: not checked: {plain(', '.join(trace.unchecked))}", err=True)
        typer.echo(
            render_check_json(scan, dependencies, unchecked=trace.unchecked)
            if json_output
            else render_check(scan, dependencies, unchecked=trace.unchecked)
        )

        statuses = {item.status for item in dependencies.packages}
        if trace.failed or trace.unchecked or "UNVERIFIED_OFFLINE" in statuses:
            raise typer.Exit(DEGRADED)
        if scan.dangerous_sinks or scan.bandit_findings or "HALLUCINATED_404" in statuses:
            raise typer.Exit(BLOCK)
        raise typer.Exit(PASS)


def _is_manifest(path: Path) -> bool:
    """Say whether a path is a dependency manifest itself."""
    if not path.is_file():
        return False
    return path.name == "pyproject.toml" or (
        path.suffix == ".txt"
        and (path.name.startswith("requirements") or path.name.endswith("-requirements.txt"))
    )


@app.command()
def gate(
    path: Annotated[Path, typer.Argument(exists=True, help="FastAPI file or directory.")],
    no_patch: Annotated[
        bool, typer.Option("--no-patch", help="Stop after a confirmed exploit.")
    ] = False,
    git_diff: Annotated[
        bool, typer.Option("--git-diff", help="Prioritize routes on changed lines.")
    ] = False,
    base: Annotated[
        str | None,
        typer.Option("--base", help="Git ref to diff against. Default: merge base with main."),
    ] = None,
    fail_open: Annotated[
        bool, typer.Option("--fail-open", help="Exit 0 when the run is degraded.")
    ] = False,
    json_output: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    report: Annotated[
        Path | None,
        typer.Option(
            "--report",
            help="Write the report here: JSON for a .json path, Markdown otherwise.",
        ),
    ] = None,
    apply: Annotated[
        bool,
        typer.Option(
            "--apply", help="Apply a verified patch to a clean git worktree. Never re-gates."
        ),
    ] = False,
) -> None:
    """Run the authoritative pre-merge gate (Flow 2)."""
    import asyncio

    from raksa_cli.exit_codes import DEGRADED, PASS
    from raksa_cli.render import plain, render_gate, render_gate_json
    from raksa_core.fixtures import FixtureError
    from raksa_core.gitdiff import GitDiffError
    from raksa_core.loader import LoaderError
    from raksa_core.logging import get_logger
    from raksa_core.redaction import Redactor

    if base is not None and not git_diff:
        raise typer.BadParameter("--base needs --git-diff", param_hint="--base")
    if apply and no_patch:
        raise typer.BadParameter("--apply cannot be combined with --no-patch", param_hint="--apply")
    root = path if path.is_dir() else path.parent
    if apply:
        problem = _worktree_problem(root)
        if problem:
            typer.echo(f"raksa gate: --apply refused: {plain(problem)}", err=True)
            raise typer.Exit(DEGRADED)
    try:
        request = _prepare(path, git_diff=git_diff, base=base)
    except (LoaderError, FixtureError, GitDiffError, OSError, ValueError) as error:
        _finish_unrun(f"raksa gate: {plain(str(error))}", fail_open)

    try:
        scan = asyncio.run(_run_gate(request, patch=not no_patch))
    except Exception as error:
        # An unexpected error must not leave as exit code 1: that means "blocked".
        get_logger("cli.gate").exception("raksa gate crashed")
        _finish_unrun(f"raksa gate: internal error ({type(error).__name__})", fail_open)
    redactor = Redactor()
    typer.echo(
        render_gate_json(scan, redactor=redactor)
        if json_output
        else render_gate(scan, redactor=redactor)
    )
    code = _exit_code(scan, fail_open=fail_open)
    if code == PASS and scan.verdict != "PASS_NO_EXPLOIT_CONFIRMED":
        typer.echo(
            "WARNING: --fail-open is set. The gate did not finish and this is NOT a pass.",
            err=True,
        )
    if report is not None and not _write_report(report, scan, redactor) and code == PASS:
        code = DEGRADED
    if apply:
        _apply(scan, root)
    raise typer.Exit(code)


@dataclass(frozen=True)
class _Request:
    bundle: TargetBundle
    credentials: dict[str, str]
    smoke_requests: list[HttpRequestSpec]
    owner_read: OwnerRead | None


def _prepare(path: Path, *, git_diff: bool, base: str | None) -> _Request:
    """Load the target and everything the scan needs besides the bundle."""
    from raksa_core.fixtures import FIXTURE_FILENAME, load_fixture
    from raksa_core.gitdiff import fill_changed_lines
    from raksa_core.loader import load_config, load_target

    root = path if path.is_dir() else path.parent
    owner_read: OwnerRead | None = None
    if (root / FIXTURE_FILENAME).is_file() and path.is_dir():
        fixture = load_fixture(root)
        bundle = fixture.bundle
        credentials = dict(fixture.spec.tenant_a_headers)
        smoke = list(fixture.spec.smoke_requests)
        owner_read = _owner_read(fixture.spec)
    else:
        bundle = load_target(path)
        config = load_config(path)
        credentials = dict(config.tenant_a_headers)
        smoke = list(config.smoke_requests)
    if git_diff:
        bundle = fill_changed_lines(bundle, root, base)
    return _Request(bundle, credentials, smoke, owner_read)


def _owner_read(spec: FixtureSpec) -> OwnerRead | None:
    """The read with which tenant B sees their own secret, for the positive control."""
    from raksa_core.schemas import HttpRequestSpec
    from raksa_core.verifier import OwnerRead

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


def _docker_available() -> bool:
    """Ask the Docker daemon whether it answers."""
    import shutil
    import subprocess  # nosec B404

    docker = shutil.which("docker")
    if docker is None:
        return False
    try:
        done = subprocess.run(  # noqa: S603  # nosec B603
            [docker, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _runners(settings: Settings) -> list[SandboxRunner]:
    """The sandbox runners to try, in order, and why the others are left out."""
    from raksa_core.sandbox.daytona_factory import DaytonaV0Factory
    from raksa_core.sandbox.daytona_runner import DaytonaRunner
    from raksa_core.sandbox.docker_runner import DockerRunner
    from raksa_core.sandbox.selection import DAYTONA_MODE, DOCKER_MODE, select_runner

    selection = select_runner(settings, _docker_available)
    for mode, reason in selection.skipped:
        typer.echo(f"raksa gate: sandbox {mode} not used: {reason}", err=True)
    runners: list[SandboxRunner] = []
    for mode in selection.candidates:
        if mode == DAYTONA_MODE:
            runners.append(
                DaytonaRunner(
                    DaytonaV0Factory(settings), scan_timeout=settings.total_scan_timeout_seconds
                )
            )
        elif mode == DOCKER_MODE:
            runners.append(DockerRunner())
    return runners


def _progress(trace: StageTrace) -> None:
    from raksa_cli.render import render_stage

    if trace.status != "PENDING":
        typer.echo(render_stage(trace), err=True)


async def _run_gate(request: _Request, *, patch: bool) -> ScanResponse:
    """Run the pipeline with the real model, sandboxes and ledger."""
    import tempfile

    from raksa_core.ledger import SqliteLedgerStore
    from raksa_core.orchestrator import run_gate
    from raksa_core.redaction import Redactor

    settings = get_settings()
    ledger_path = settings.ledger_path
    scratch: tempfile.TemporaryDirectory[str] | None = None
    if settings.ledger_ephemeral:
        scratch = tempfile.TemporaryDirectory(prefix="raksa-ledger-")
        ledger_path = Path(scratch.name) / "ledger.sqlite3"
    try:
        return await run_gate(
            request.bundle,
            llm=_llm(settings),
            runners=_runners(settings),
            ledger=SqliteLedgerStore(ledger_path, redactor=Redactor()),
            patch=patch,
            settings=settings,
            on_stage=_progress,
            credentials=request.credentials,
            smoke_requests=request.smoke_requests,
            owner_read=request.owner_read,
        )
    finally:
        if scratch is not None:
            scratch.cleanup()


class _NoLLM:
    """The model of a run without a provider key: every call is a provider error."""

    async def complete(self, **_: object) -> NoReturn:
        from raksa_core.llm_client import LLMProviderError

        raise LLMProviderError("no language model API key is configured (RAKSA_LLM_API_KEY)")


def _llm(settings: Settings) -> StructuredLLM:
    """The model client. Without a key the run degrades instead of crashing."""
    from raksa_core.llm_client import OpenAICompatibleLLM

    if not settings.llm_api_key.get_secret_value().strip():
        return _NoLLM()
    return OpenAICompatibleLLM(settings)


def _exit_code(scan: ScanResponse, *, fail_open: bool) -> int:
    """The exit code of a finished run.

    A run that failed without a verdict, or that passed but could not be
    recorded, counts as degraded: a pass needs a complete run.
    """
    from raksa_cli.exit_codes import exit_code_for

    verdict = scan.verdict
    if scan.status == "FAILED" and verdict in (None, "PASS_NO_EXPLOIT_CONFIRMED"):
        verdict = "ERROR_DEGRADED"
    if verdict is None:
        verdict = "ERROR_DEGRADED"
    return exit_code_for(verdict, fail_open=fail_open)


def _finish_unrun(message: str, fail_open: bool) -> NoReturn:
    """End a run that could not start. Nothing was checked, so this is degraded."""
    from raksa_cli.exit_codes import DEGRADED, PASS

    typer.echo(f"{message}\nnothing was checked.", err=True)
    if fail_open:
        typer.echo(
            "WARNING: --fail-open is set. Nothing was checked and this is NOT a pass.", err=True
        )
    raise typer.Exit(PASS if fail_open else DEGRADED)


def _write_report(path: Path, scan: ScanResponse, redactor: Redactor) -> bool:
    from raksa_cli.render import plain
    from raksa_core.report import render_json, render_markdown

    text = (
        render_json(scan, redactor=redactor)
        if path.suffix.lower() == ".json"
        else render_markdown(scan, redactor=redactor)
    )
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as error:
        problem = plain(str(error.strerror or error))
        typer.echo(f"raksa gate: cannot write the report: {problem}", err=True)
        return False
    typer.echo(f"raksa gate: report written to {plain(str(path))}", err=True)
    return True


def _git(root: Path, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    import shutil
    import subprocess  # nosec B404

    git = shutil.which("git")
    if git is None:
        raise OSError("git is not installed")
    return subprocess.run(  # noqa: S603  # nosec B603
        [git, "-C", str(root), *args],
        capture_output=True,
        text=True,
        input=stdin,
        check=False,
    )


def _worktree_problem(root: Path) -> str | None:
    """Why a patch cannot be applied here, or None when the worktree is clean."""
    try:
        status = _git(root, "status", "--porcelain", "--untracked-files=no")
    except OSError as error:
        return str(error)
    if status.returncode != 0:
        return "the target is not in a git worktree"
    if status.stdout.strip():
        return "the worktree has uncommitted changes to tracked files"
    return None


def _apply(scan: ScanResponse, root: Path) -> None:
    """Apply the verified patch. The result is a proposal: it is not gated again."""
    from raksa_cli.render import plain

    if scan.verdict != "PATCHED_VERIFIED" or not scan.unified_diff:
        typer.echo("raksa gate: --apply skipped: there is no verified patch.", err=True)
        return
    problem = _worktree_problem(root)
    if problem:
        typer.echo(f"raksa gate: --apply refused: {plain(problem)}", err=True)
        return
    patch = scan.unified_diff if scan.unified_diff.endswith("\n") else scan.unified_diff + "\n"
    try:
        check = _git(root, "apply", "--check", "-", stdin=patch)
        done = _git(root, "apply", "-", stdin=patch) if check.returncode == 0 else check
    except OSError as error:
        typer.echo(f"raksa gate: --apply failed: {plain(str(error))}", err=True)
        return
    if done.returncode != 0:
        typer.echo(f"raksa gate: --apply failed: {plain(done.stderr.strip())}", err=True)
        return
    typer.echo(
        "raksa gate: patch applied. Review it, commit it and run `raksa gate` again.", err=True
    )


@app.command()
def mcp(
    workspace: Annotated[
        Path | None,
        typer.Option(help="Directory the server may read. Default: RAKSA_WORKSPACE_ROOT or cwd."),
    ] = None,
) -> None:
    """Start the MCP server over stdio."""
    from raksa_cli.exit_codes import DEGRADED
    from raksa_cli.render import plain
    from raksa_mcp.server import resolve_workspace, serve_stdio

    try:
        root = resolve_workspace(workspace)
    except ValueError as error:
        typer.echo(f"raksa mcp: {plain(str(error))}", err=True)
        raise typer.Exit(DEGRADED) from None
    if not serve_stdio(root):
        typer.echo("raksa mcp stopped before any check ran: nothing was checked.", err=True)
        raise typer.Exit(DEGRADED)


@ledger_app.command("verify")
def ledger_verify(
    path: Annotated[
        Path | None,
        typer.Option(help="Ledger file. Default: RAKSA_LEDGER_PATH or .raksa/ledger.sqlite3."),
    ] = None,
) -> None:
    """Recompute the hash chain and name the first broken entry.

    Exit 0 when intact, 1 when broken, 2 when the ledger cannot be read.

    Limit: whoever can write the file can rebuild the whole chain, and cutting off
    the newest runs leaves a valid chain. This shows accidental or partial
    changes, not a determined owner.
    """
    from raksa_cli.exit_codes import BLOCK, DEGRADED, PASS
    from raksa_cli.render import plain
    from raksa_core.ledger import LedgerError, verify_ledger

    target = path if path is not None else get_settings().ledger_path
    try:
        report = verify_ledger(target)
    except LedgerError as error:
        typer.echo(f"raksa ledger verify: {plain(str(error))}: nothing was checked.", err=True)
        raise typer.Exit(DEGRADED) from None
    if report.intact:
        typer.echo(f"ledger intact: {report.checked} runs verified")
        raise typer.Exit(PASS)
    typer.echo(
        plain(
            f"ledger broken at entry {report.broken_seq} (scan_id {report.broken_scan_id}): "
            f"{report.reason}; {report.checked} earlier runs verified"
        ),
        err=True,
    )
    raise typer.Exit(BLOCK)


if __name__ == "__main__":
    app()
