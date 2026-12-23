"""Command-line entry point.

A command that is not implemented yet exits with DEGRADED. A security gate must
never report success for a check it did not run.
"""

from pathlib import Path
from typing import Annotated, NoReturn

import typer

from raksa_cli.exit_codes import DEGRADED
from raksa_core import __version__

app = typer.Typer(
    name="raksa",
    help="Security gate for Python FastAPI services.",
    no_args_is_help=True,
    add_completion=False,
)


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
    fast: Annotated[bool, typer.Option("--fast", help="Static checks only.")] = False,
) -> None:
    """Run the fast static checks (Flow 1)."""
    _not_implemented("check")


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


if __name__ == "__main__":
    app()
