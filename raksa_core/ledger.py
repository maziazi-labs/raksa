"""Audit ledger: an append-only, hash-chained record of every run.

Each row stores one finished run as canonical JSON, the digest of the row before
it and its own digest: `sha256(prev_hash + payload)`. The payload is the whole
`ScanResponse` except `run_digest`, which cannot cover itself.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing, suppress
from pathlib import Path
from typing import Any, Final, Protocol

import aiosqlite

from raksa_core.redaction import Redactor
from raksa_core.schemas import ScanResponse

__all__ = ["GENESIS_HASH", "LedgerStore", "SqliteLedgerStore", "canonical_json", "chain_digest"]

GENESIS_HASH: Final = "0" * 64

#: How long a writer waits for another writer before SQLite reports a locked file.
BUSY_TIMEOUT_SECONDS: Final = 10.0

# `prev_hash` is unique, so two rows can never continue the chain from the same run.
# The insert trigger is for INSERT OR REPLACE: it removes the row it conflicts with,
# and SQLite does not fire the delete trigger for that by default.
_SCHEMA: Final = """
CREATE TABLE runs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL UNIQUE,
    prev_hash TEXT NOT NULL UNIQUE,
    run_digest TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL
);
CREATE TRIGGER runs_no_replace BEFORE INSERT ON runs
WHEN EXISTS (
    SELECT 1 FROM runs
    WHERE seq = NEW.seq OR scan_id = NEW.scan_id
        OR prev_hash = NEW.prev_hash OR run_digest = NEW.run_digest
)
BEGIN SELECT RAISE(ABORT, 'the ledger is append-only'); END;
CREATE TRIGGER runs_no_update BEFORE UPDATE ON runs
BEGIN SELECT RAISE(ABORT, 'the ledger is append-only'); END;
CREATE TRIGGER runs_no_delete BEFORE DELETE ON runs
BEGIN SELECT RAISE(ABORT, 'the ledger is append-only'); END;
"""


class LedgerStore(Protocol):
    async def append(self, scan: ScanResponse) -> str:
        """Persist a finished run and return its digest, chained to the previous run."""
        ...

    async def get(self, scan_id: str) -> ScanResponse | None: ...


def canonical_json(payload: dict[str, Any]) -> str:
    """The one text form of a payload, so that equal payloads have equal digests."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def chain_digest(prev_hash: str, payload_json: str) -> str:
    """The digest of a canonical payload, chained to the run before it."""
    return hashlib.sha256((prev_hash + payload_json).encode("utf-8")).hexdigest()


class SqliteLedgerStore:
    """A `LedgerStore` in one SQLite file, safe for concurrent writers.

    `redactor` is mandatory and belongs to the running scan: every string passes
    through it, so a value an earlier stage missed still cannot be stored. A
    process that only reads can pass an empty `Redactor()`.
    """

    def __init__(self, path: Path, *, redactor: Redactor) -> None:
        # Resolved, so that a symlink to a ledger that does not exist yet works.
        self._path = path.resolve()
        self._redactor = redactor

    async def append(self, scan: ScanResponse) -> str:
        """Persist a finished run and return its digest, chained to the previous run.

        A run that is not finished raises `ValueError`. A `scan_id` that is
        already stored raises `sqlite3.IntegrityError` and changes nothing. A
        cancelled call may already have stored the run: check with `get` before
        a retry.
        """
        if scan.status not in ("COMPLETED", "FAILED"):
            raise ValueError(f"only a finished run can be stored, not one that is {scan.status}")
        payload = self._redactor.redact_value(scan.model_dump(mode="json", exclude={"run_digest"}))
        payload_json = canonical_json(payload)

        await asyncio.to_thread(_create_ledger, self._path)
        async with self._connect() as db:
            # IMMEDIATE takes the write lock before the read: no other writer can
            # append between reading the last digest and inserting the next row.
            # Leaving the block early closes the connection, which rolls back
            # unless the commit has already run.
            await db.execute("BEGIN IMMEDIATE")
            async with db.execute("SELECT run_digest FROM runs ORDER BY seq DESC LIMIT 1") as rows:
                last = await rows.fetchone()
            prev_hash = GENESIS_HASH if last is None else str(last[0])
            digest = chain_digest(prev_hash, payload_json)
            await db.execute(
                "INSERT INTO runs (scan_id, prev_hash, run_digest, payload) VALUES (?, ?, ?, ?)",
                (payload["scan_id"], prev_hash, digest, payload_json),
            )
            await db.commit()
        return digest

    async def get(self, scan_id: str) -> ScanResponse | None:
        """Return a stored run with its `run_digest`, or `None` when it is unknown."""
        if not await asyncio.to_thread(self._path.exists):
            return None
        query = "SELECT payload, run_digest FROM runs WHERE scan_id = ?"
        async with self._connect() as db, db.execute(query, (scan_id,)) as rows:
            row = await rows.fetchone()
        if row is None:
            return None
        return ScanResponse.model_validate({**json.loads(row[0]), "run_digest": row[1]})

    def _connect(self) -> aiosqlite.Connection:
        """Open the existing ledger. `mode=rw` keeps SQLite from creating the file."""
        return aiosqlite.connect(
            f"{self._path.as_uri()}?mode=rw",
            uri=True,
            timeout=BUSY_TIMEOUT_SECONDS,
            isolation_level=None,
        )


def _create_ledger(path: Path) -> None:
    """Create an empty ledger only its owner can access; keep one that exists.

    The file is prepared under a temporary name and then linked into place, so no
    writer ever sees it without its schema or outside WAL mode. Switching a shared
    file to WAL does not wait for the busy timeout: concurrent first writers would
    fail with "database is locked".
    """
    if path.exists():
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # mkstemp creates the file with mode 0600. SQLite gives the -wal and -shm
    # files the mode of the database file.
    handle, name = tempfile.mkstemp(prefix=f"{path.name}.", suffix=".tmp", dir=path.parent)
    os.close(handle)
    try:
        with closing(sqlite3.connect(name)) as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(_SCHEMA)
        # Unlike a rename, a link never replaces a ledger another writer created.
        with suppress(FileExistsError):
            os.link(name, path)
    finally:
        os.unlink(name)
