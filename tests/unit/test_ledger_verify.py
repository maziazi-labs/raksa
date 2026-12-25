"""`raksa ledger verify`: a changed, a deleted and a reordered row are each named."""

import asyncio
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from typer.testing import CliRunner

from raksa_cli.main import app
from raksa_core.ledger import LedgerError, SqliteLedgerStore, verify_ledger
from raksa_core.redaction import Redactor
from raksa_core.schemas import ScanResponse

runner = CliRunner()


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / ".raksa" / "ledger.sqlite3"


async def fill(path: Path, count: int = 4) -> None:
    store = SqliteLedgerStore(path, redactor=Redactor())
    for n in range(1, count + 1):
        await store.append(ScanResponse(scan_id=f"scan-{n}", status="COMPLETED"))


def tamper(path: Path, *statements: str) -> None:
    """Change the file the way an owner with a SQLite shell would: triggers first."""
    with closing(sqlite3.connect(path)) as db:
        for trigger in ("runs_no_update", "runs_no_delete", "runs_no_replace"):
            db.execute(f"DROP TRIGGER {trigger}")
        for statement in statements:
            db.execute(statement)
        db.commit()


def verify(path: Path) -> tuple[int, str]:
    result = runner.invoke(app, ["ledger", "verify", "--path", str(path)])
    return result.exit_code, result.output


async def test_an_intact_ledger_exits_zero(path: Path) -> None:
    await fill(path)

    code, output = verify(path)

    assert code == 0
    assert "4 runs" in output
    assert verify_ledger(path).intact


async def test_an_empty_ledger_is_intact(path: Path) -> None:
    await SqliteLedgerStore(path, redactor=Redactor()).append(
        ScanResponse(scan_id="s", status="FAILED")
    )
    tamper(path)
    with closing(sqlite3.connect(path)) as db:
        db.execute("DELETE FROM runs")
        db.commit()

    assert verify_ledger(path).checked == 0
    assert verify(path)[0] == 0


async def test_a_changed_row_is_named(path: Path) -> None:
    await fill(path)
    tamper(path, "UPDATE runs SET payload = replace(payload, 'COMPLETED', 'FAILED') WHERE seq = 2")

    code, output = verify(path)

    assert code == 1
    assert "entry 2" in output
    assert "scan-2" in output
    assert verify_ledger(path).checked == 1


async def test_a_deleted_row_is_named(path: Path) -> None:
    await fill(path)
    tamper(path, "DELETE FROM runs WHERE seq = 2")

    code, output = verify(path)

    # The row after the gap is the first one that no longer follows its predecessor.
    assert code == 1
    assert "entry 3" in output


async def test_a_reordered_row_is_named(path: Path) -> None:
    await fill(path)
    tamper(
        path,
        "UPDATE runs SET seq = 100 WHERE seq = 2",
        "UPDATE runs SET seq = 2 WHERE seq = 3",
        "UPDATE runs SET seq = 3 WHERE seq = 100",
    )

    code, output = verify(path)

    assert code == 1
    assert "entry 2" in output
    assert "scan-3" in output


async def test_a_payload_moved_to_another_scan_id_is_named(path: Path) -> None:
    await fill(path)
    tamper(path, "UPDATE runs SET scan_id = 'other' WHERE seq = 4")

    report = verify_ledger(path)

    assert not report.intact
    assert report.broken_seq == 4


async def test_verification_leaves_the_file_unchanged(path: Path) -> None:
    await fill(path)
    before = await asyncio.to_thread(path.read_bytes)

    verify_ledger(path)

    assert await asyncio.to_thread(path.read_bytes) == before


def test_a_missing_ledger_is_not_a_pass(path: Path) -> None:
    code, output = verify(path)

    assert code == 2
    assert "nothing was checked" in output
    assert not path.exists()


def test_a_file_that_is_not_a_ledger_is_not_a_pass(tmp_path: Path) -> None:
    other = tmp_path / "other.sqlite3"
    other.write_text("not a database")

    with pytest.raises(LedgerError):
        verify_ledger(other)
    assert verify(other)[0] == 2


def test_verifying_needs_no_gate_extra(path: Path) -> None:
    """`aiosqlite` belongs to the `gate` extra; a base install must still verify."""
    code = (
        "import sys; sys.modules['aiosqlite'] = None\n"
        "from raksa_cli.main import app\n"
        "from typer.testing import CliRunner\n"
        f"r = CliRunner().invoke(app, ['ledger', 'verify', '--path', {str(path)!r}])\n"
        "sys.exit(r.exit_code)"
    )
    # A missing ledger exits 2 through the command itself, not through an ImportError.
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 2, result.stderr
