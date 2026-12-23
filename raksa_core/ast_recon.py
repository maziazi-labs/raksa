"""Stage 1: deterministic static recon. No LLM, no execution of the target."""

from pathlib import Path

from raksa_core.deps.pypi import check_dependencies as _check_dependencies
from raksa_core.schemas import DependencyCheckResult, StaticScanResult, TargetBundle


def scan_bundle(bundle: TargetBundle) -> StaticScanResult:
    """Extract routes, dangerous sinks, Bandit findings and unsupported imports."""
    raise NotImplementedError("static recon is not implemented yet")


async def check_dependencies(manifest: Path) -> DependencyCheckResult:
    """Check that every package a manifest names exists on PyPI.

    Only a confirmed HTTP 404 marks a package as hallucinated.
    """
    return await _check_dependencies(manifest)
