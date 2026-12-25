"""Command-line entry point.

A command that is not implemented yet exits with DEGRADED. A security gate must
never report success for a check it did not run.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from raksa_cli.exit_codes import BLOCK, DEGRADED, PASS
from raksa_cli.render import render_check, render_check_json
from raksa_core import __version__
from raksa_core.ast_recon import check_dependencies as _check_dependencies
from raksa_core.ast_recon import scan_bundle
from raksa_core.deps.manifest import ManifestError
from raksa_core.ledger import LedgerError, verify_ledger
from raksa_core.loader import LoaderError, load_target
from raksa_core.logging import get_logger
from raksa_core.schemas import StaticScanResult
from raksa_core.settings import get_settings

LOGGER = get_logger("core.recon")

app = typer.Typer(
    name="raksa",
    help="Security gate for Python FastAPI services.",
    no_args_is_help=True,
    add_completion=False,
)

ledger_app = typer.Typer(help="Inspect the audit ledger.", no_args_is_help=True)
app.add_typer(ledger_app, name="ledger")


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


def _not_implemented(command: str) -> NoReturn:
    typer.echo(f"raksa {command} is not implemented yet: nothing was checked.", err=True)
    raise typer.Exit(DEGRADED)


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)


@app.command()
def check(
    path: Annotated[Path, typer.Argument(exists=True, help="File or directory to check.")],
    json_output: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    fast: Annotated[
        bool,
        typer.Option("--fast", hidden=True, help="Deprecated: check is already fast."),
    ] = False,
) -> None:
    """Run the fast, read-only static checks (Flow 1)."""
    scan = StaticScanResult()
    trace = _TraceWatcher()
    if not _is_manifest(path):
        try:
            bundle = load_target(path)
        except (LoaderError, OSError, ValueError) as error:
            typer.echo(f"raksa check: {error}", err=True)
            raise typer.Exit(DEGRADED) from None
        LOGGER.addHandler(trace)
        try:
            scan = scan_bundle(bundle)
        finally:
            LOGGER.removeHandler(trace)

    manifest = path if path.is_dir() or _is_manifest(path) else path.parent
    try:
        dependencies = asyncio.run(_check_dependencies(manifest))
    except (ManifestError, OSError, ValueError) as error:
        typer.echo(f"raksa check: dependency check failed: {error}", err=True)
        raise typer.Exit(DEGRADED) from None

    if trace.unchecked:
        typer.echo(f"raksa check: not checked: {', '.join(trace.unchecked)}", err=True)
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
    fail_open: Annotated[
        bool, typer.Option("--fail-open", help="Exit 0 when the run is degraded.")
    ] = False,
) -> None:
    """Run the authoritative pre-merge gate (Flow 2)."""
    _not_implemented("gate")


@app.command()
def mcp(
    workspace: Annotated[
        Path | None,
        typer.Option(help="Directory the server may read. Default: RAKSA_WORKSPACE_ROOT or cwd."),
    ] = None,
) -> None:
    """Start the MCP server over stdio."""
    from raksa_mcp.server import resolve_workspace, serve_stdio

    try:
        root = resolve_workspace(workspace)
    except ValueError as error:
        typer.echo(f"raksa mcp: {error}", err=True)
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
    target = path if path is not None else get_settings().ledger_path
    try:
        report = verify_ledger(target)
    except LedgerError as error:
        typer.echo(f"raksa ledger verify: {error}: nothing was checked.", err=True)
        raise typer.Exit(DEGRADED) from None
    if report.intact:
        typer.echo(f"ledger intact: {report.checked} runs verified")
        raise typer.Exit(PASS)
    typer.echo(
        f"ledger broken at entry {report.broken_seq} (scan_id {report.broken_scan_id}): "
        f"{report.reason}; {report.checked} earlier runs verified",
        err=True,
    )
    raise typer.Exit(BLOCK)


if __name__ == "__main__":
    app()
