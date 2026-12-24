"""The audit ledger: one unbroken chain, a private file and no secret in it."""

import asyncio
import hashlib
import json
import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from raksa_core.ledger import GENESIS_HASH, LedgerStore, SqliteLedgerStore
from raksa_core.redaction import CANARY_CAPTURED, REDACTED, Redactor
from raksa_core.schemas import HttpRequestSpec, HttpTranscript, ScanResponse, StageTrace

CANARY = "0123456789abcdef0123456789abcdef"
API_KEY = "sk-test-not-a-real-key"


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / ".raksa" / "ledger.sqlite3"


@pytest.fixture
def open_umask() -> Iterator[None]:
    """A umask that hides nothing, so a wrong mode shows."""
    previous = os.umask(0)
    yield
    os.umask(previous)


def exists(path: Path) -> bool:
    return path.exists()


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def store_at(path: Path) -> SqliteLedgerStore:
    return SqliteLedgerStore(path, redactor=Redactor())


def scan(scan_id: str = "scan-1", **fields: Any) -> ScanResponse:
    return ScanResponse(scan_id=scan_id, **{"status": "COMPLETED", **fields})


def rows(path: Path) -> list[tuple[str, str, str, str]]:
    with closing(sqlite3.connect(path)) as db:
        return db.execute(
            "SELECT scan_id, prev_hash, run_digest, payload FROM runs ORDER BY seq"
        ).fetchall()


def assert_one_chain(path: Path, scan_ids: set[str]) -> None:
    """Recompute the chain from the issue's formula, not from the module's helpers."""
    stored = rows(path)
    assert len(stored) == len(scan_ids)
    assert {row[0] for row in stored} == scan_ids
    previous = "0" * 64
    for _, prev_hash, digest, payload in stored:
        assert prev_hash == previous
        canonical = json.dumps(json.loads(payload), sort_keys=True, separators=(",", ":"))
        assert digest == hashlib.sha256((previous + canonical).encode()).hexdigest()
        previous = digest


async def test_twenty_concurrent_appends_form_one_chain(path: Path) -> None:
    store: LedgerStore = store_at(path)
    ids = {f"scan-{n}" for n in range(20)}

    digests = await asyncio.gather(*(store.append(scan(i)) for i in ids))

    assert_one_chain(path, ids)
    assert set(digests) == {row[2] for row in rows(path)}


async def test_separate_stores_on_a_new_file_share_one_chain(path: Path) -> None:
    ids = {f"scan-{n}" for n in range(20)}

    await asyncio.gather(*(store_at(path).append(scan(i)) for i in ids))

    assert_one_chain(path, ids)
    # The losers of the race to create the ledger leave nothing behind.
    assert os.listdir(path.parent) == [path.name]


async def test_the_first_run_follows_the_genesis_hash(path: Path) -> None:
    await store_at(path).append(scan())

    assert rows(path)[0][1] == GENESIS_HASH == "0" * 64


async def test_the_payload_is_every_field_except_the_digest(path: Path) -> None:
    await store_at(path).append(scan(run_digest="f" * 64))

    payload = json.loads(rows(path)[0][3])
    assert set(payload) == set(ScanResponse.model_fields) - {"run_digest"}


async def test_a_stored_run_comes_back_with_its_digest(path: Path) -> None:
    original = scan(
        stages=[StageTrace(stage="recon", status="COMPLETED", detail="café ✓")],
        transcripts=[
            HttpTranscript(
                request=HttpRequestSpec(method="POST", path="/x", body={"b": [1, None], "a": 1.5}),
                status=200,
                phase="baseline",
            )
        ],
    )

    digest = await store_at(path).append(original)

    assert await store_at(path).get("scan-1") == original.model_copy(update={"run_digest": digest})


async def test_an_unknown_run_is_none(path: Path) -> None:
    store = store_at(path)
    assert await store.get("scan-1") is None
    assert not exists(path)
    await store.append(scan())
    assert await store.get("scan-2") is None


async def test_a_repeated_scan_id_is_refused_and_the_chain_goes_on(path: Path) -> None:
    store = store_at(path)
    await store.append(scan("a"))
    with pytest.raises(sqlite3.IntegrityError):
        await store.append(scan("a", review_reason="a different story"))
    await store.append(scan("b"))

    assert_one_chain(path, {"a", "b"})


@pytest.mark.parametrize("status", ["QUEUED", "RUNNING"])
async def test_an_unfinished_run_is_refused(path: Path, status: str) -> None:
    with pytest.raises(ValueError, match="finished"):
        await store_at(path).append(scan(status=status))

    assert not exists(path)


async def test_a_failed_run_is_kept(path: Path) -> None:
    await store_at(path).append(scan(status="FAILED"))

    assert_one_chain(path, {"scan-1"})


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE runs SET payload = '{}'",
        "DELETE FROM runs",
        "INSERT OR REPLACE INTO runs VALUES (1, 'x', 'x', 'x', '{}')",
        "INSERT OR REPLACE INTO runs SELECT NULL, scan_id, 'x', 'x', '{}' FROM runs",
        "INSERT OR REPLACE INTO runs SELECT NULL, 'x', prev_hash, 'x', '{}' FROM runs",
        "INSERT OR REPLACE INTO runs SELECT NULL, 'x', 'x', run_digest, '{}' FROM runs",
    ],
)
async def test_a_stored_run_cannot_be_changed(path: Path, statement: str) -> None:
    await store_at(path).append(scan())

    with (
        closing(sqlite3.connect(path)) as db,
        pytest.raises(sqlite3.IntegrityError, match="append-only"),
    ):
        db.execute(statement)

    assert_one_chain(path, {"scan-1"})


async def test_no_canary_or_key_reaches_the_file(path: Path) -> None:
    store = SqliteLedgerStore(path, redactor=Redactor({"tenant_b": CANARY}, secrets=[API_KEY]))
    leaky = HttpTranscript(
        request=HttpRequestSpec(method="GET", path="/", headers={"X-Key": API_KEY}),
        status=200,
        body=f"secret={CANARY}",
        phase="exploit",
    )

    await store.append(scan(transcripts=[leaky], review_reason=f"saw {CANARY}"))

    for file in path.parent.iterdir():
        content = file.read_bytes()
        assert CANARY.encode() not in content
        assert API_KEY.encode() not in content
    payload = rows(path)[0][3]
    assert CANARY_CAPTURED in payload
    assert REDACTED in payload


@pytest.mark.usefixtures("open_umask")
async def test_the_file_is_private_and_in_wal_mode(path: Path) -> None:
    await store_at(path).append(scan())

    assert mode_of(path) == 0o600
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        # An open connection keeps the side files, which hold the same data.
        db.execute("SELECT * FROM runs").fetchall()
        side_files = [path.with_name(path.name + suffix) for suffix in ("-wal", "-shm")]
        assert [mode_of(file) for file in side_files] == [0o600, 0o600]


@pytest.mark.usefixtures("open_umask")
async def test_a_symlink_to_a_missing_ledger_creates_a_private_target(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere" / "ledger.sqlite3"
    link = tmp_path / "ledger.sqlite3"
    link.symlink_to(target)

    await store_at(link).append(scan())

    assert mode_of(target) == 0o600
