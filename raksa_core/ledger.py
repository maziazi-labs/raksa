"""Audit ledger: an append-only, hash-chained record of every run."""

from typing import Final, Protocol

from raksa_core.schemas import ScanResponse

GENESIS_HASH: Final = "0" * 64


class LedgerStore(Protocol):
    async def append(self, scan: ScanResponse) -> str:
        """Persist a finished run and return its digest, chained to the previous run."""
        ...

    async def get(self, scan_id: str) -> ScanResponse | None: ...
