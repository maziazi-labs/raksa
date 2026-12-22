"""Raksa core: the engine shared by the CLI, the MCP server and the REST API."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("raksa")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0.0.0"

__all__ = ["__version__"]
