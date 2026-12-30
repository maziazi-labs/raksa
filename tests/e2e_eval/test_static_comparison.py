"""Offline tests of the Bandit and Semgrep comparison logic.

The tools themselves run in ``static_comparison.py``; these tests cover the
rules that decide what counts: a finding only counts when it names the
fixture's vulnerability class and sits in the handler of the fixture's route,
and the Raksa column equals the live table published in #203.
"""

from __future__ import annotations

import re
from pathlib import Path

from raksa_core.fixtures import list_fixtures, load_fixture
from tests.e2e_eval.static_comparison import (
    BENCHMARK_DOC,
    RAKSA_203,
    Finding,
    bandit_findings,
    count_findings,
    route_handlers,
    semgrep_findings,
)

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"


def _finding(rule: str, klass: str, fixture_id: str, line: int) -> Finding:
    return Finding(
        tool="bandit",
        rule=rule,
        klass=klass,
        path=f"fixtures/{fixture_id}/app.py",
        line=line,
        message="test",
    )


def test_count_requires_the_class_and_the_route_of_the_fixture() -> None:
    fixture = load_fixture(FIXTURES_DIR / "sqli-lookup")
    source = (FIXTURES_DIR / "sqli-lookup" / "app.py").read_text(encoding="utf-8")
    handler = next(item for item in route_handlers(source) if item.route == "/lookup")
    findings = [
        _finding("B608", "sqli", "sqli-lookup", handler.start + 2),
        _finding("B108", "other", "sqli-lookup", 15),
    ]
    result = count_findings(fixture, source, findings)
    assert result.raw == 2
    assert result.counted == 1
    assert result.flagged is True
    assert result.counted_rules == ("B608",)

    other_route = next(item for item in route_handlers(source) if item.route == "/health")
    findings = [_finding("B608", "sqli", "sqli-lookup", other_route.start + 1)]
    assert count_findings(fixture, source, findings).counted == 0

    findings = [_finding("B608", "cmdi", "sqli-lookup", handler.start + 2)]
    assert count_findings(fixture, source, findings).counted == 0


def test_benign_fixture_is_flagged_by_a_finding_in_its_target_route() -> None:
    fixture = load_fixture(FIXTURES_DIR / "benign-subprocess-list")
    source = (FIXTURES_DIR / "benign-subprocess-list" / "app.py").read_text(encoding="utf-8")
    handler = next(item for item in route_handlers(source) if item.route == "/resolve")
    result = count_findings(
        fixture, source, [_finding("B603", "cmdi", "benign-subprocess-list", handler.start + 2)]
    )
    assert result.counted == 1
    assert result.flagged is True

    module_level = [_finding("B105", "other", "benign-subprocess-list", 1)]
    assert count_findings(fixture, source, module_level).counted == 0


def test_tool_output_is_parsed_and_classified() -> None:
    bandit_raw = {
        "results": [
            {
                "test_id": "B608",
                "filename": "fixtures/sqli-lookup/app.py",
                "line_number": 57,
                "issue_text": "Possible SQL injection vector through string-based query.",
            },
            {
                "test_id": "B108",
                "filename": "fixtures/sqli-lookup/app.py",
                "line_number": 15,
                "issue_text": "Probable insecure usage of temp file/directory.",
            },
        ]
    }
    findings = bandit_findings(bandit_raw)
    assert [(item.rule, item.klass, item.line) for item in findings] == [
        ("B608", "sqli", 57),
        ("B108", "other", 15),
    ]

    semgrep_raw = {
        "results": [
            {
                "check_id": (
                    "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
                ),
                "path": "fixtures/cmdi-ping/app.py",
                "start": {"line": 28},
                "extra": {"message": "Found subprocess with shell=True."},
            }
        ]
    }
    findings = semgrep_findings(semgrep_raw)
    assert [(item.rule, item.klass, item.line) for item in findings] == [
        (
            "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
            "cmdi",
            28,
        )
    ]


def _docker_table() -> dict[str, tuple[str, str]]:
    text = BENCHMARK_DOC.read_text(encoding="utf-8")
    docker = text[text.index("### Docker sandbox") : text.index("### Daytona sandbox")]
    rows = [line for line in docker.splitlines() if line.startswith("| ") and "`" in line]
    rows = [line for line in rows if not line.startswith("| Fixture ")]
    table: dict[str, tuple[str, str]] = {}
    for line in rows:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 8 or not re.fullmatch(r"[a-z0-9-]+", cells[0]):
            continue
        table[cells[0]] = (cells[6], cells[7])
    return table


def test_raksa_column_equals_the_203_table() -> None:
    fixtures = list_fixtures(FIXTURES_DIR)
    table = _docker_table()
    assert len(fixtures) == 14
    assert set(table) == {fixture.spec.id for fixture in fixtures}
    assert set(RAKSA_203) == set(table)
    for fixture in fixtures:
        detected, false_positives = table[fixture.spec.id]
        expected = detected if fixture.spec.vuln_class is not None else false_positives
        assert RAKSA_203[fixture.spec.id] == expected
        assert expected.endswith("%)")
    assert RAKSA_203["sqli-lookup"] == "5/5 (100.0%)"
    assert RAKSA_203["path-preview"] == "4/5 (80.0%)"
    assert RAKSA_203["benign-admin-route"] == "0/5 (0.0%)"
