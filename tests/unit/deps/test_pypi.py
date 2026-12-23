"""Tests for the PyPI existence check."""

import json
import time
from pathlib import Path

import httpx
from pytest import MonkeyPatch

from raksa_core import ast_recon
from raksa_core.deps.pypi import (
    CACHE_FILE_NAME,
    HALLUCINATED_TTL_SECONDS,
    OFFLINE_TTL_SECONDS,
    check_dependencies,
)
from raksa_core.schemas import DependencyCheckResult, PackageStatus


def _requirements(directory: Path, *names: str) -> Path:
    path = directory / "requirements.txt"
    path.write_text("\n".join(names) + "\n", encoding="utf-8")
    return path


def _transport(responses: dict[str, int | str], seen: list[httpx.Request]) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        name = request.url.path.split("/")[2]
        outcome = responses[name]
        if outcome == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        assert isinstance(outcome, int)
        return httpx.Response(outcome)

    return httpx.MockTransport(handle)


async def test_200_404_503_and_timeout_map_to_the_right_state(tmp_path: Path) -> None:
    manifest = _requirements(tmp_path, "exists", "missing", "broken", "slow")
    seen: list[httpx.Request] = []
    transport = _transport({"exists": 200, "missing": 404, "broken": 503, "slow": "timeout"}, seen)

    result = await check_dependencies(manifest, transport=transport, cache_dir=tmp_path / "cache")

    assert {package.name: package.status for package in result.packages} == {
        "exists": "VERIFIED",
        "missing": "HALLUCINATED_404",
        "broken": "UNVERIFIED_OFFLINE",
        "slow": "UNVERIFIED_OFFLINE",
    }
    assert len(seen) == 4


async def test_a_second_run_makes_no_request(tmp_path: Path) -> None:
    manifest = _requirements(tmp_path, "exists", "missing", "broken", "slow")
    seen: list[httpx.Request] = []
    transport = _transport({"exists": 200, "missing": 404, "broken": 503, "slow": "timeout"}, seen)
    cache_dir = tmp_path / "cache"

    first = await check_dependencies(manifest, transport=transport, cache_dir=cache_dir)
    assert len(seen) == 4
    seen.clear()

    second = await check_dependencies(manifest, transport=transport, cache_dir=cache_dir)

    assert seen == []
    assert second == first


async def test_only_the_package_name_is_sent(tmp_path: Path) -> None:
    manifest = _requirements(tmp_path, "requests")
    seen: list[httpx.Request] = []
    transport = _transport({"requests": 200}, seen)

    await check_dependencies(manifest, transport=transport, cache_dir=tmp_path / "cache")

    assert len(seen) == 1
    request = seen[0]
    assert request.method == "GET"
    assert str(request.url) == "https://pypi.org/pypi/requests/json"
    assert request.url.query == b""
    assert request.content == b""
    assert all(str(tmp_path) not in value for value in request.headers.values())


async def test_a_corrupt_cache_is_ignored(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / CACHE_FILE_NAME).write_text("{not json", encoding="utf-8")
    manifest = _requirements(tmp_path, "requests")
    seen: list[httpx.Request] = []
    transport = _transport({"requests": 200}, seen)

    result = await check_dependencies(manifest, transport=transport, cache_dir=cache_dir)

    assert [package.status for package in result.packages] == ["VERIFIED"]
    assert len(seen) == 1
    payload = json.loads((cache_dir / CACHE_FILE_NAME).read_text(encoding="utf-8"))
    assert payload["requests"]["status"] == "VERIFIED"


async def test_an_entry_with_an_unknown_status_is_ignored(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / CACHE_FILE_NAME).write_text(
        json.dumps({"requests": {"status": "BOGUS", "expires_at": time.time() + 3600}}),
        encoding="utf-8",
    )
    manifest = _requirements(tmp_path, "requests")
    seen: list[httpx.Request] = []
    transport = _transport({"requests": 404}, seen)

    result = await check_dependencies(manifest, transport=transport, cache_dir=cache_dir)

    assert [package.status for package in result.packages] == ["HALLUCINATED_404"]
    assert len(seen) == 1


async def test_a_404_is_cached_for_less_time_than_a_verified_package(tmp_path: Path) -> None:
    manifest = _requirements(tmp_path, "exists", "missing", "broken")
    seen: list[httpx.Request] = []
    transport = _transport({"exists": 200, "missing": 404, "broken": 503}, seen)
    cache_dir = tmp_path / "cache"

    await check_dependencies(manifest, transport=transport, cache_dir=cache_dir)

    payload = json.loads((cache_dir / CACHE_FILE_NAME).read_text(encoding="utf-8"))
    now = time.time()
    verified_left = payload["exists"]["expires_at"] - now
    missing_left = payload["missing"]["expires_at"] - now
    offline_left = payload["broken"]["expires_at"] - now
    assert 23 * 3600 < verified_left <= 24 * 3600
    assert 0 < missing_left <= HALLUCINATED_TTL_SECONDS
    assert 0 < offline_left <= OFFLINE_TTL_SECONDS
    assert missing_left < verified_left
    assert offline_left < verified_left
    assert [entry.name for entry in cache_dir.iterdir()] == [CACHE_FILE_NAME]


async def test_a_non_finite_expiry_is_ignored(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / CACHE_FILE_NAME).write_text(
        '{"missing": {"status": "VERIFIED", "expires_at": NaN}}', encoding="utf-8"
    )
    manifest = _requirements(tmp_path, "missing")
    seen: list[httpx.Request] = []
    transport = _transport({"missing": 404}, seen)

    result = await check_dependencies(manifest, transport=transport, cache_dir=cache_dir)

    assert [package.status for package in result.packages] == ["HALLUCINATED_404"]
    assert len(seen) == 1


async def test_an_expired_entry_is_checked_again(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / CACHE_FILE_NAME).write_text(
        json.dumps({"missing": {"status": "HALLUCINATED_404", "expires_at": time.time() - 1}}),
        encoding="utf-8",
    )
    manifest = _requirements(tmp_path, "missing")
    seen: list[httpx.Request] = []
    transport = _transport({"missing": 200}, seen)

    result = await check_dependencies(manifest, transport=transport, cache_dir=cache_dir)

    assert [package.status for package in result.packages] == ["VERIFIED"]
    assert len(seen) == 1


async def test_skipped_entries_are_not_checked(tmp_path: Path) -> None:
    manifest = _requirements(
        tmp_path,
        "requests",
        "-e ./libs/Local_Pkg",
        "git+https://example.com/o/r.git",
    )
    seen: list[httpx.Request] = []
    transport = _transport({"requests": 200}, seen)

    result = await check_dependencies(manifest, transport=transport, cache_dir=tmp_path / "cache")

    assert {(package.name, package.status) for package in result.packages} == {
        ("requests", "VERIFIED"),
        ("local-pkg", "SKIPPED_NON_PYPI"),
        ("r", "SKIPPED_NON_PYPI"),
    }
    assert [request.url.path for request in seen] == ["/pypi/requests/json"]


async def test_a_workspace_directory_and_a_pyproject_are_read(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["requests>=2"]\n', encoding="utf-8"
    )
    seen: list[httpx.Request] = []
    transport = _transport({"requests": 200}, seen)

    from_directory = await check_dependencies(
        tmp_path, transport=transport, cache_dir=tmp_path / "cache"
    )
    from_file = await check_dependencies(
        tmp_path / "pyproject.toml", transport=transport, cache_dir=tmp_path / "cache"
    )

    assert [package.status for package in from_directory.packages] == ["VERIFIED"]
    assert from_file == from_directory
    assert len(seen) == 1


async def test_ast_recon_check_dependencies_delegates(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    manifest = tmp_path / "requirements.txt"
    expected = DependencyCheckResult(packages=[PackageStatus(name="requests", status="VERIFIED")])
    calls: list[Path] = []

    async def fake_check(path: Path) -> DependencyCheckResult:
        calls.append(path)
        return expected

    monkeypatch.setattr(ast_recon, "_check_dependencies", fake_check)

    assert await ast_recon.check_dependencies(manifest) == expected
    assert calls == [manifest]
