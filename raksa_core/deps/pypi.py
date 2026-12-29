"""Check that package names exist on PyPI, with a local cache.

Only a confirmed HTTP 404 marks a package as hallucinated: a timeout, a
server error or a missing network connection leaves the name unverified.
The request carries the package name and nothing else: no path, no project
name and no user data. Results are cached in the user cache directory for a
day, written atomically; a 404 is cached for less time, because a name that
does not exist today can be registered tomorrow.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import math
import os
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TypeGuard

from raksa_core.deps.manifest import (
    ManifestResult,
    parse_manifests,
    parse_pyproject,
    parse_requirements,
)
from raksa_core.schemas import DependencyCheckResult, PackageStatus

if TYPE_CHECKING:
    import httpx

__all__ = ["CACHE_FILE_NAME", "check_dependencies"]

PYPI_URL = "https://pypi.org/pypi/{name}/json"
"""The JSON endpoint: the package name is the only thing in the URL."""

TIMEOUT_SECONDS = 1.2
"""How long one lookup may take before the package is unverified."""

CACHE_TTL_SECONDS = 24 * 60 * 60
"""How long a result stays valid in the cache."""

HALLUCINATED_TTL_SECONDS = 60 * 60
"""How long a 404 stays valid: the name can be registered later."""

OFFLINE_TTL_SECONDS = 15 * 60
"""How long a failed lookup stays valid: the network can come back sooner."""

CACHE_FILE_NAME = "pypi.json"
"""The cache file inside the user cache directory."""

MAX_CONCURRENCY = 8
"""How many lookups may be in flight at once."""

CacheStatus = Literal["VERIFIED", "HALLUCINATED_404", "UNVERIFIED_OFFLINE"]
CacheEntry = tuple[CacheStatus, float]

_CACHE_STATUSES: tuple[CacheStatus, ...] = ("VERIFIED", "HALLUCINATED_404", "UNVERIFIED_OFFLINE")
_TTL: dict[CacheStatus, int] = {
    "VERIFIED": CACHE_TTL_SECONDS,
    "HALLUCINATED_404": HALLUCINATED_TTL_SECONDS,
    "UNVERIFIED_OFFLINE": OFFLINE_TTL_SECONDS,
}


async def check_dependencies(
    manifest: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    cache_dir: Path | None = None,
) -> DependencyCheckResult:
    """Check every package a manifest names against PyPI.

    ``manifest`` is a ``requirements.txt``, a ``pyproject.toml`` or a
    workspace directory that holds them. Only a confirmed HTTP 404 marks a
    package as hallucinated; timeouts, server errors and network failures
    leave it unverified. Entries the manifest cannot look up on PyPI are
    reported as ``SKIPPED_NON_PYPI``. ``transport`` and ``cache_dir`` exist
    for tests; a normal call leaves them to httpx and the user cache.
    """
    parsed = _parse_manifest(manifest)
    cache_path = (cache_dir if cache_dir is not None else _cache_dir()) / CACHE_FILE_NAME
    cache = _load_cache(cache_path)
    missing = [name for name in parsed.packages if name not in cache]

    if missing:
        fresh = await _check_uncached(missing, transport)
        now = time.time()
        for name, status in fresh.items():
            cache[name] = (status, now + _TTL[status])
        _save_cache(cache_path, cache)

    skipped = sorted({entry.name for entry in parsed.skipped} - set(parsed.packages))
    packages = [PackageStatus(name=name, status=cache[name][0]) for name in parsed.packages]
    packages.extend(PackageStatus(name=name, status="SKIPPED_NON_PYPI") for name in skipped)
    return DependencyCheckResult(packages=packages)


def _parse_manifest(manifest: Path) -> ManifestResult:
    """Read the package names of a manifest file or a workspace directory."""
    if manifest.is_dir():
        return parse_manifests(manifest)
    if manifest.name == "pyproject.toml":
        return parse_pyproject(manifest)
    return parse_requirements(manifest)


async def _check_uncached(
    names: Sequence[str], transport: httpx.AsyncBaseTransport | None
) -> dict[str, CacheStatus]:
    """Look every name up on PyPI, concurrently and without any extra data."""
    import httpx

    gate = asyncio.Semaphore(MAX_CONCURRENCY)
    timeout = httpx.Timeout(TIMEOUT_SECONDS)
    async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
        results = await asyncio.gather(*(_lookup(client, name, gate) for name in names))
    return dict(zip(names, results, strict=True))


async def _lookup(client: httpx.AsyncClient, name: str, gate: asyncio.Semaphore) -> CacheStatus:
    """Ask PyPI whether one package exists."""
    import httpx

    async with gate:
        try:
            response = await client.get(PYPI_URL.format(name=name))
        except httpx.HTTPError:
            return "UNVERIFIED_OFFLINE"
    if response.status_code == 404:
        return "HALLUCINATED_404"
    if response.status_code == 200:
        return "VERIFIED"
    return "UNVERIFIED_OFFLINE"


def _cache_dir() -> Path:
    """The user cache directory of this platform."""
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "raksa"
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            return Path(local) / "raksa"
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return Path(xdg) / "raksa"
    return Path.home() / ".cache" / "raksa"


def _is_cache_status(value: object) -> TypeGuard[CacheStatus]:
    return value in _CACHE_STATUSES


def _load_cache(path: Path) -> dict[str, CacheEntry]:
    """Read the cache, ignoring a missing, corrupt or expired entry."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    now = time.time()
    entries: dict[str, CacheEntry] = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not isinstance(entry, dict):
            continue
        status = entry.get("status")
        expires_at = entry.get("expires_at")
        if not _is_cache_status(status):
            continue
        if isinstance(expires_at, bool) or not isinstance(expires_at, int | float):
            continue
        if not math.isfinite(expires_at) or expires_at <= now:
            continue
        entries[name] = (status, float(expires_at))
    return entries


def _save_cache(path: Path, entries: Mapping[str, CacheEntry]) -> None:
    """Write the cache atomically, so a crash cannot leave a half file."""
    payload = {
        name: {"status": status, "expires_at": expires_at}
        for name, (status, expires_at) in entries.items()
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
    except OSError:
        return
    tmp_path = Path(temporary)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(payload, stream)
        os.replace(tmp_path, path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
