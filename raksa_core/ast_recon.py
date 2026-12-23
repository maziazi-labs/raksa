"""Stage 1: deterministic static recon. No LLM, no execution of the target."""

from __future__ import annotations

import ast
import json
from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path
from typing import cast

from raksa_core.deps.pypi import check_dependencies as _check_dependencies
from raksa_core.logging import get_logger
from raksa_core.recon.auth import extract_auth_dependencies
from raksa_core.recon.bandit import scan_bandit
from raksa_core.recon.imports import classify_imports, missing_dependencies
from raksa_core.recon.routes import extract_routes

# Imported to make each finder a symbol of this module; _SINK_FINDERS resolves
# them by name at call time so a part can be replaced or tested on its own.
from raksa_core.recon.sinks.cmdi import find_cmdi_sinks  # noqa: F401
from raksa_core.recon.sinks.idor import find_idor_sinks  # noqa: F401
from raksa_core.recon.sinks.path_traversal import find_path_traversal_sinks  # noqa: F401
from raksa_core.recon.sinks.sqli import find_sqli_sinks  # noqa: F401
from raksa_core.schemas import (
    BanditFinding,
    DependencyCheckResult,
    EndpointInfo,
    SinkInfo,
    StaticScanResult,
    TargetBundle,
)

LOGGER = get_logger("core.recon")

_Finding = EndpointInfo | SinkInfo | BanditFinding

# The shared tree of each file is handed to every sink finder. The names are
# resolved at call time so a part can be replaced or tested on its own.
_SINK_FINDERS: tuple[tuple[str, str], ...] = (
    ("sqli", "find_sqli_sinks"),
    ("cmdi", "find_cmdi_sinks"),
    ("path_traversal", "find_path_traversal_sinks"),
    ("idor", "find_idor_sinks"),
)


def scan_bundle(bundle: TargetBundle) -> StaticScanResult:
    """Run every static recon part over the bundle and assemble the result.

    Each Python file is parsed once into a tree that is shared between the
    four sink finders. Unparseable files are left out of the Bandit bundle so
    one broken file does not erase the findings of the valid ones.
    `extract_routes`, `extract_auth_dependencies` and `classify_imports` take
    source text by contract and parse their own trees; `scan_bandit` works in
    its own temporary directory.

    Every part runs on its own: a failing part is reported in the log trace
    and leaves its field empty without stopping the other parts. Findings of
    each list are ordered by changed lines first, then file and line, so the
    same bundle always gives the same JSON.
    """
    changed = {name: set(lines) for name, lines in (bundle.changed_lines or {}).items()}

    routes: list[EndpointInfo] = _run_part("routes", lambda: extract_routes(bundle.files), [])
    endpoints: list[EndpointInfo] = _run_part(
        "auth", lambda: extract_auth_dependencies(bundle.files, routes), routes
    )

    trees, broken = _parse(bundle.files)
    sinks: list[SinkInfo] = []
    for name, symbol in _SINK_FINDERS:
        finder = cast("Callable[[str, ast.Module], list[SinkInfo]]", globals()[symbol])
        for path, tree in trees.items():
            sinks.extend(_run_part(f"{name}:{path}", partial(finder, path, tree), []))

    # A file Bandit cannot parse would make it fail the whole bundle. Skip the
    # broken files so the valid ones still produce findings.
    bandit_files = {name: text for name, text in bundle.files.items() if name not in broken}
    if bandit_files:
        entry = bundle.entry_file if bundle.entry_file in bandit_files else next(iter(bandit_files))
        bandit_bundle = bundle.model_copy(update={"files": bandit_files, "entry_file": entry})
        bandit_findings: list[BanditFinding] = _run_part(
            "bandit", lambda: scan_bandit(bandit_bundle, sinks), []
        )
    else:
        bandit_findings = []

    def _missing() -> list[str]:
        return missing_dependencies(classify_imports(bundle.files))

    missing_deps: list[str] = _run_part("imports", _missing, [])

    return StaticScanResult(
        endpoints=_sort(endpoints, changed),
        dangerous_sinks=_sort(sinks, changed),
        bandit_findings=_sort(bandit_findings, changed),
        missing_deps=missing_deps,
    )


async def check_dependencies(manifest: Path) -> DependencyCheckResult:
    """Check that every package a manifest names exists on PyPI.

    Only a confirmed HTTP 404 marks a package as hallucinated.
    """
    return await _check_dependencies(manifest)


def _run_part[T](name: str, part: Callable[[], T], default: T) -> T:
    """Run one recon part, reporting a failure in the trace without propagating it."""
    try:
        return part()
    except Exception as error:
        LOGGER.warning("recon part %s failed: %s: %s", name, type(error).__name__, error)
        return default


def _parse(files: dict[str, str]) -> tuple[dict[str, ast.Module], set[str]]:
    """Parse each Python file once, reporting a syntax error in the trace."""
    trees: dict[str, ast.Module] = {}
    broken: set[str] = set()
    for name in sorted(files):
        if not name.endswith(".py"):
            continue
        try:
            trees[name] = ast.parse(files[name], filename=name)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
            LOGGER.warning("cannot parse %s: %s: %s", name, type(error).__name__, error)
            broken.add(name)
    return trees, broken


def _sort[F: EndpointInfo | SinkInfo | BanditFinding](
    items: list[F], changed: Mapping[str, set[int]]
) -> list[F]:
    """Order findings by changed lines first, then file, line and content."""
    return sorted(items, key=lambda item: _order_key(item, changed))


def _order_key(finding: _Finding, changed: Mapping[str, set[int]]) -> tuple[int, str, int, str]:
    """The stable sort key of one finding."""
    return (
        0 if finding.line in changed.get(finding.file, set()) else 1,
        finding.file,
        finding.line,
        json.dumps(finding.model_dump(), sort_keys=True, default=str),
    )
