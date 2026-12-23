"""Tests for static recon assembly."""

import ast

import pytest

from raksa_core import ast_recon
from raksa_core.schemas import TargetBundle

APP = """\
import os

import missing_pkg_xyz
from fastapi import Depends, FastAPI, Header

app = FastAPI()

password = "hardcoded_secret_value"

def get_tenant(x_tenant_id: str = Header()):
    return x_tenant_id

@app.get("/items/{item_id}")
def get_item(item_id: int, tenant_id: str = Depends(get_tenant), cursor=Depends(get_cursor)):
    cursor.execute(f"SELECT * FROM items WHERE id = {item_id}")
    os.system(f"echo {item_id}")
    return open(f"/srv/{item_id}").read()

@app.get("/record/{record_id}")
def read_record(record_id: int, db=Depends(get_db)):
    return db.get(Item, record_id)
"""


def _bundle(source: str = APP, **kwargs: object) -> TargetBundle:
    return TargetBundle(files={"app.py": source}, entry_file="app.py", **kwargs)


def _line_of(source: str, fragment: str) -> int:
    return next(
        number for number, text in enumerate(source.splitlines(), start=1) if fragment in text
    )


def test_scan_bundle_runs_every_part() -> None:
    result = ast_recon.scan_bundle(_bundle())

    assert len(result.endpoints) == 2
    assert "header:x-tenant-id" in result.endpoints[0].auth_dependencies
    assert {sink.vuln_class for sink in result.dangerous_sinks} == {
        "sqli",
        "cmdi",
        "path_traversal",
        "idor",
    }
    assert any(finding.test_id.startswith("B105") for finding in result.bandit_findings)
    assert "missing_pkg_xyz" in result.missing_deps


def test_scanning_the_same_bundle_twice_gives_identical_json() -> None:
    bundle = _bundle(changed_lines={"app.py": [_line_of(APP, "db.get(Item")]})

    first = ast_recon.scan_bundle(bundle)
    second = ast_recon.scan_bundle(bundle)

    assert first.model_dump_json() == second.model_dump_json()


def test_findings_on_changed_lines_come_first() -> None:
    changed_line = _line_of(APP, "db.get(Item")
    result = ast_recon.scan_bundle(_bundle(changed_lines={"app.py": [changed_line]}))

    assert result.dangerous_sinks[0].line == changed_line
    rest = result.dangerous_sinks[1:]
    assert rest == sorted(rest, key=lambda sink: (sink.file, sink.line, sink.call))


def test_changed_lines_take_priority_over_file_order() -> None:
    second_file = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/record/{record_id}")
def read_record(record_id: int, db=Depends(get_db)):
    return db.get(Item, record_id)
"""
    bundle = TargetBundle(
        files={"a.py": APP, "b.py": second_file},
        entry_file="a.py",
        changed_lines={"b.py": [5, 7]},
    )

    result = ast_recon.scan_bundle(bundle)

    assert result.dangerous_sinks[0].file == "b.py"
    assert result.dangerous_sinks[0].line == 7
    assert result.endpoints[0].file == "b.py"


def test_a_failing_part_is_reported_in_the_trace_and_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*args: object, **kwargs: object) -> list[object]:
        raise RuntimeError("bandit exploded")

    monkeypatch.setattr(ast_recon, "scan_bandit", broken)

    with caplog.at_level("WARNING", logger="raksa.core.recon"):
        result = ast_recon.scan_bundle(_bundle())

    assert result.bandit_findings == []
    assert len(result.endpoints) == 2
    assert len(result.dangerous_sinks) >= 4
    assert any(
        "bandit" in record.message and "bandit exploded" in record.message
        for record in caplog.records
    )


def test_a_failing_sink_finder_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*args: object, **kwargs: object) -> list[object]:
        raise RuntimeError("sqli exploded")

    monkeypatch.setattr(ast_recon, "find_sqli_sinks", broken)

    with caplog.at_level("WARNING", logger="raksa.core.recon"):
        result = ast_recon.scan_bundle(_bundle())

    assert {sink.vuln_class for sink in result.dangerous_sinks} == {
        "cmdi",
        "path_traversal",
        "idor",
    }
    assert any(
        "sqli:app.py" in record.message and "sqli exploded" in record.message
        for record in caplog.records
    )


def test_a_syntax_error_in_one_file_does_not_stop_the_scan(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bundle = TargetBundle(
        files={"app.py": APP, "broken.py": "def broken(:\n"},
        entry_file="app.py",
    )

    with caplog.at_level("WARNING", logger="raksa.core.recon"):
        result = ast_recon.scan_bundle(bundle)

    assert {sink.vuln_class for sink in result.dangerous_sinks} == {
        "sqli",
        "cmdi",
        "path_traversal",
        "idor",
    }
    assert any(finding.test_id.startswith("B105") for finding in result.bandit_findings)
    assert any("broken.py" in record.message for record in caplog.records)


def test_the_parsed_tree_is_shared_between_sink_finders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, list[tuple[str, int]]] = {}

    def recorder(name: str):
        def finder(file: str, tree: ast.Module) -> list[object]:
            seen.setdefault(name, []).append((file, id(tree)))
            return []

        return finder

    for name in ("sqli", "cmdi", "path_traversal", "idor"):
        monkeypatch.setattr(ast_recon, f"find_{name}_sinks", recorder(name))

    result = ast_recon.scan_bundle(_bundle())

    assert len(result.dangerous_sinks) == 0
    assert set(seen) == {"sqli", "cmdi", "path_traversal", "idor"}
    trees = seen["sqli"]
    assert all(entries == trees for entries in seen.values())
