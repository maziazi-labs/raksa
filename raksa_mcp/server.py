"""Serve the fast, read-only scan tools to AI coding agents over MCP.

The server exposes exactly two tools: ``raksa_scan_file`` returns a
``StaticScanResult`` and ``raksa_check_dependencies`` returns a
``DependencyCheckResult``. Both are annotated read-only.

Every request path is resolved (symlinks included) once and must stay inside
the workspace that was resolved when the server started. A path that leaves
the workspace is refused before any file is opened, and an error tells the
agent what to do without ever echoing the contents of a file.

Nothing but the MCP protocol is written to stdout. Logs go to stderr.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations

from raksa_core.ast_recon import check_dependencies, scan_bundle
from raksa_core.deps.manifest import ManifestError
from raksa_core.loader import LoaderError, load_target
from raksa_core.logging import configure_logging, get_logger
from raksa_core.schemas import DependencyCheckResult, StaticScanResult

__all__ = ["ENV_WORKSPACE_ROOT", "create_server", "resolve_workspace", "serve_stdio"]

ENV_WORKSPACE_ROOT = "RAKSA_WORKSPACE_ROOT"
"""The variable that names the workspace when ``--workspace`` is not given."""

LOGGER = get_logger("mcp.server")

# Install the redacting logging pipeline before the server runs. It writes to stderr,
# so nothing but the MCP protocol reaches stdout.
configure_logging()

_READ_ONLY = ToolAnnotations(read_only_hint=True)
"""Both tools only read files inside the workspace; neither changes anything."""


class _SessionState:
    """What happened during one stdio session.

    A run that served no check never reports success, the same rule the CLI
    follows for a command that did not run.
    """

    def __init__(self) -> None:
        self.called = False


def resolve_workspace(workspace: Path | str | None = None) -> Path:
    """The one directory the server may read, resolved once at start.

    ``workspace`` (from ``--workspace``) wins, then ``RAKSA_WORKSPACE_ROOT``,
    then the current directory. The result is absolute and has every symlink
    resolved, so a later request cannot move the boundary.
    """
    if workspace is not None:
        chosen: Path | str = workspace
    else:
        configured = os.environ.get(ENV_WORKSPACE_ROOT, "").strip()
        chosen = configured if configured else Path.cwd()
    root = Path(chosen).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"workspace {root} is not a directory")
    return root


def create_server(workspace: Path | str | None = None) -> FastMCP:
    """Build the FastMCP server bound to one resolved workspace."""
    root = resolve_workspace(workspace)
    state = _SessionState()
    return _build_server(root, state)


def serve_stdio(workspace: Path | str | None = None) -> bool:
    """Serve the tools over stdio until the client disconnects.

    Returns whether any tool was called before the session ended, so the CLI
    can exit degraded when nothing was checked.
    """
    root = resolve_workspace(workspace)
    state = _SessionState()
    server = _build_server(root, state)
    server.run(transport="stdio", show_banner=False)
    return state.called


def _build_server(root: Path, state: _SessionState) -> FastMCP:
    """Create the server and register the two tools bound to ``root``."""
    server = FastMCP(
        name="raksa",
        instructions=(
            "Read-only security checks for Python FastAPI code. "
            f"Only paths inside the workspace {root} can be read."
        ),
        mask_error_details=True,
    )

    @server.tool(
        name="raksa_scan_file",
        description=(
            "Run the fast, read-only static scan over a Python file or "
            "directory inside the workspace. Returns routes, dangerous sinks, "
            "Bandit findings and imports the sandbox cannot satisfy."
        ),
        annotations=_READ_ONLY,
    )
    def raksa_scan_file(path: str) -> StaticScanResult:
        target = _resolve_inside(root, path)
        _require_exists(target, path)
        try:
            bundle = load_target(target)
            result = scan_bundle(bundle)
        except LoaderError as error:
            raise ToolError(
                f"cannot scan {path}: {error}. Pass a path to a readable Python "
                "file or directory inside the workspace."
            ) from None
        except Exception as error:
            LOGGER.warning("scan of %s failed: %s", path, type(error).__name__)
            raise ToolError(
                f"scanning {path} failed. Check that it is valid Python code "
                "inside the workspace and try again."
            ) from None
        state.called = True
        return result

    @server.tool(
        name="raksa_check_dependencies",
        description=(
            "Check every package named by a requirements.txt, pyproject.toml "
            "or directory inside the workspace against PyPI. Only a confirmed "
            "HTTP 404 marks a package as hallucinated."
        ),
        annotations=_READ_ONLY,
    )
    async def raksa_check_dependencies(manifest_path: str) -> DependencyCheckResult:
        target = _resolve_inside(root, manifest_path)
        _require_exists(target, manifest_path)
        try:
            result = await check_dependencies(target)
        except ManifestError as error:
            raise ToolError(
                f"cannot check dependencies of {manifest_path}: {error}. Pass a "
                "requirements.txt, pyproject.toml or directory inside the workspace."
            ) from None
        except Exception as error:
            LOGGER.warning("dependency check of %s failed: %s", manifest_path, type(error).__name__)
            raise ToolError(
                f"checking dependencies of {manifest_path} failed. Check that the "
                "manifest is readable inside the workspace and try again."
            ) from None
        state.called = True
        return result

    return server


def _resolve_inside(root: Path, requested: str) -> Path:
    """Resolve a requested path and require it to stay inside ``root``.

    Symlinks are followed before the check, so a link that leaves the
    workspace is refused here, before anything is read.
    """
    if "\x00" in requested:
        raise ToolError(
            "the path contains a null byte. Pass a path to a file inside the workspace."
        )
    try:
        resolved = (root / requested).resolve()
    except (OSError, RuntimeError):
        raise ToolError(
            f"{requested} cannot be resolved. Pass a path to a readable file inside the workspace."
        ) from None
    if not resolved.is_relative_to(root):
        raise ToolError(
            f"{requested} is outside the workspace {root}. Pass a path inside the workspace."
        )
    return resolved


def _require_exists(target: Path, requested: str) -> None:
    """Refuse a path that is not an existing file or directory."""
    if not target.exists():
        raise ToolError(
            f"{requested} does not exist inside the workspace. Pass a path to "
            "an existing file or directory inside the workspace."
        )
    if not (target.is_file() or target.is_dir()):
        raise ToolError(
            f"{requested} is not a file or directory. Pass a path to a file or "
            "directory inside the workspace."
        )
