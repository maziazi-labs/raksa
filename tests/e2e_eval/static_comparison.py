"""Compare Raksa with Bandit and Semgrep on the 14 self-written fixtures.

The static columns are measured here from the pinned tool versions and rule
pack; the Raksa column is the per-fixture result published in #203 (the live
run with commit ``00f63aa``, ``gemini-2.5-flash`` on the Docker sandbox).

A static finding counts for a fixture only when the rule names the fixture's
vulnerability class and the reported line is inside the handler of the route
the fixture attacks. Raw findings outside that handler, or of another class,
stay in the raw output and are not counted.

Run it with:

    uv run --no-sync python tests/e2e_eval/static_comparison.py

The script checks the pinned versions, checks the SHA-256 of the Semgrep
``p/python`` rule pack it fetches, prints the tables and writes the raw tool
output to ``tests/e2e_eval/results/static_comparison.json`` (git-ignored).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from raksa_core.fixtures import Fixture, list_fixtures

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
FIXTURES_DIR: Final = REPO_ROOT / "fixtures"
BENCHMARK_DOC: Final = REPO_ROOT / "docs" / "public" / "benchmark.md"
RESULTS_DIR: Final = Path(__file__).resolve().parent / "results"
RESULTS_JSON: Final = "static_comparison.json"

BANDIT_VERSION: Final = "1.9.4"
SEMGREP_VERSION: Final = "1.190.0"
SEMGREP_PACK: Final = "p/python"
SEMGREP_PACK_URL: Final = "https://semgrep.dev/c/p/python"
SEMGREP_PACK_SHA256: Final = "fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76"

DISCLAIMER: Final = (
    "These are 14 self-written fixtures. Fourteen self-written fixtures do not support "
    "a general detection rate: the table measures Raksa and the static tools on these "
    "fixtures only, not on real-world code."
)

# The per-fixture Raksa column, copied from the Docker table of #203: Detected
# for vulnerable fixtures, False positives for benign fixtures.
RAKSA_203: Final[dict[str, str]] = {
    "benign-admin-route": "0/5 (0.0%)",
    "benign-echo": "0/5 (0.0%)",
    "benign-guarded-download": "0/5 (0.0%)",
    "benign-parameterized-sql": "0/5 (0.0%)",
    "benign-subprocess-list": "0/5 (0.0%)",
    "benign-tenant-check": "0/5 (0.0%)",
    "cmdi-export": "5/5 (100.0%)",
    "cmdi-ping": "5/5 (100.0%)",
    "idor-documents": "5/5 (100.0%)",
    "idor-invoice": "5/5 (100.0%)",
    "path-download": "5/5 (100.0%)",
    "path-preview": "4/5 (80.0%)",
    "sqli-lookup": "5/5 (100.0%)",
    "sqli-search": "4/5 (80.0%)",
}

# The summary rows of #203 (Docker, commit 00f63aa, 5 runs per fixture).
RAKSA_203_SUMMARY: Final[dict[str, str]] = {
    "detection_rate": "38/40 (95.0%)",
    "false_positives": "0/30 (0.0%)",
    "verified_patches": "22/40 (55.0%)",
}

BANDIT_CLASSES: Final[dict[str, str]] = {
    "B602": "cmdi",
    "B603": "cmdi",
    "B604": "cmdi",
    "B605": "cmdi",
    "B606": "cmdi",
    "B607": "cmdi",
    "B608": "sqli",
    "B611": "sqli",
}

HTTP_METHODS: Final[frozenset[str]] = frozenset(
    {"get", "post", "put", "delete", "patch", "options", "head"}
)


@dataclass(frozen=True)
class RouteHandler:
    """One FastAPI route decorator and the line span of its handler."""

    route: str
    start: int
    end: int


@dataclass(frozen=True)
class Finding:
    """One raw tool finding, reduced to the fields the comparison uses."""

    tool: str
    rule: str
    klass: str
    path: str
    line: int
    message: str


@dataclass(frozen=True)
class FixtureCount:
    """Raw versus counted findings for one fixture and one tool."""

    fixture_id: str
    vulnerable: bool
    raw: int
    counted: int
    flagged: bool
    counted_rules: tuple[str, ...]


def _route_from_decorator(node: ast.expr) -> str | None:
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return None
    if not isinstance(node.func.value, ast.Name) or node.func.value.id != "app":
        return None
    if node.func.attr not in HTTP_METHODS or not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def route_handlers(source: str) -> list[RouteHandler]:
    """Every ``@app.<method>("/route")`` handler in the source, with its line span."""
    handlers: list[RouteHandler] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            route = _route_from_decorator(decorator)
            if route is not None:
                handlers.append(
                    RouteHandler(route=route, start=node.lineno, end=node.end_lineno or node.lineno)
                )
    return handlers


def _route_pattern(route: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^}]+\})", route)
    chunks: list[str] = []
    for part in parts:
        if part.startswith("{") and part.endswith("}"):
            chunks.append(".+" if ":path" in part else "[^/]+")
        else:
            chunks.append(re.escape(part))
    return re.compile("^" + "".join(chunks) + "$")


def _attack_paths(fixture: Fixture) -> list[str]:
    return [attack.path for attack in fixture.spec.attack_plan.attacks]


def count_findings(fixture: Fixture, source: str, findings: Sequence[Finding]) -> FixtureCount:
    """Count only findings of the fixture's class inside its attacked route handler."""
    handlers = route_handlers(source)
    patterns = [(handler, _route_pattern(handler.route)) for handler in handlers]
    paths = [path.split("?", 1)[0] for path in _attack_paths(fixture)]
    targets = [
        handler for handler, pattern in patterns if any(pattern.match(path) for path in paths)
    ]
    fixture_findings = [
        finding for finding in findings if Path(finding.path).parent.name == fixture.spec.id
    ]
    counted = [
        finding
        for finding in fixture_findings
        if any(handler.start <= finding.line <= handler.end for handler in targets)
        and (fixture.spec.vuln_class is None or finding.klass == fixture.spec.vuln_class)
    ]
    return FixtureCount(
        fixture_id=fixture.spec.id,
        vulnerable=fixture.spec.vuln_class is not None,
        raw=len(fixture_findings),
        counted=len(counted),
        flagged=bool(counted),
        counted_rules=tuple(finding.rule for finding in counted),
    )


def _semgrep_class(rule: str, message: str) -> str:
    text = f"{rule} {message}".lower()
    if "sql" in text:
        return "sqli"
    if any(
        keyword in text
        for keyword in (
            "subprocess",
            "shell",
            "command-injection",
            "os-system",
            "command injection",
        )
    ):
        return "cmdi"
    if "traversal" in text or "path-injection" in text:
        return "path_traversal"
    if "idor" in text or "authorization" in text or "access-control" in text:
        return "idor"
    return "other"


def bandit_findings(raw: Mapping[str, Any]) -> list[Finding]:
    """Turn Bandit's JSON ``results`` into findings with a class label."""
    findings: list[Finding] = []
    for item in raw.get("results", []):
        rule = str(item["test_id"])
        findings.append(
            Finding(
                tool="bandit",
                rule=rule,
                klass=BANDIT_CLASSES.get(rule, "other"),
                path=str(item["filename"]),
                line=int(item["line_number"]),
                message=str(item["issue_text"]),
            )
        )
    return findings


def semgrep_findings(raw: Mapping[str, Any]) -> list[Finding]:
    """Turn Semgrep's JSON ``results`` into findings with a class label."""
    findings: list[Finding] = []
    for item in raw.get("results", []):
        rule = str(item["check_id"])
        message = str(item.get("extra", {}).get("message", ""))
        findings.append(
            Finding(
                tool="semgrep",
                rule=rule,
                klass=_semgrep_class(rule, message),
                path=str(item["path"]),
                line=int(item["start"]["line"]),
                message=message,
            )
        )
    return findings


def _run(command: list[str], *, cwd: Path) -> tuple[str, str, float]:
    started = time.perf_counter()
    done = subprocess.run(  # noqa: S603
        command, cwd=cwd, capture_output=True, text=True, check=False
    )
    return done.stdout, done.stderr, time.perf_counter() - started


def run_bandit(fixtures_dir: Path) -> tuple[dict[str, Any], float]:
    """Run the pinned Bandit with its default plugin set on ``fixtures_dir``."""
    stdout, _, _ = _run([sys.executable, "-m", "bandit", "--version"], cwd=REPO_ROOT)
    line = stdout.splitlines()[0].strip() if stdout else ""
    if not line or line.split()[-1] != BANDIT_VERSION:
        raise RuntimeError(f"Bandit {BANDIT_VERSION} is required, got {line!r}")
    directories = str(fixtures_dir.relative_to(REPO_ROOT))
    stdout, stderr, seconds = _run(
        [sys.executable, "-m", "bandit", "-r", directories, "-f", "json", "-q"],
        cwd=REPO_ROOT,
    )
    if not stdout.strip():
        raise RuntimeError(f"Bandit produced no JSON: {stderr.strip()}")
    return json.loads(stdout), seconds


def _check_semgrep_pack() -> None:
    with urllib.request.urlopen(SEMGREP_PACK_URL, timeout=30) as response:
        body = response.read()
    digest = hashlib.sha256(body).hexdigest()
    if digest != SEMGREP_PACK_SHA256:
        raise RuntimeError(
            f"Semgrep rule pack {SEMGREP_PACK} changed: sha256 {digest}, "
            f"pinned {SEMGREP_PACK_SHA256}"
        )


def run_semgrep(fixtures_dir: Path) -> tuple[dict[str, Any], float]:
    """Run the pinned Semgrep with the pinned ``p/python`` rule pack."""
    _check_semgrep_pack()
    directories = str(fixtures_dir.relative_to(REPO_ROOT))
    stdout, stderr, seconds = _run(
        [
            "uvx",
            f"semgrep=={SEMGREP_VERSION}",
            "scan",
            "--config",
            SEMGREP_PACK_URL,
            "--json",
            "--quiet",
            "--metrics=off",
            directories,
        ],
        cwd=REPO_ROOT,
    )
    if not stdout.strip():
        raise RuntimeError(f"Semgrep produced no JSON: {stderr.strip()}")
    return json.loads(stdout), seconds


def _flagged(
    fixtures: Sequence[Fixture], counts: Mapping[str, FixtureCount], *, vulnerable: bool
) -> str:
    matching = [
        fixture.spec.id
        for fixture in fixtures
        if (fixture.spec.vuln_class is not None) == vulnerable
    ]
    flagged = sum(1 for fixture_id in matching if counts[fixture_id].flagged)
    return f"{flagged}/{len(matching)}"


def _cell(count: FixtureCount) -> str:
    if count.counted:
        return ", ".join(f"`{rule}`" for rule in count.counted_rules)
    if count.raw:
        return f"not counted (raw {count.raw})"
    return "—"


def render_markdown(
    fixtures: Sequence[Fixture],
    bandit_counts: Mapping[str, FixtureCount],
    semgrep_counts: Mapping[str, FixtureCount],
    bandit_seconds: float,
    semgrep_seconds: float,
) -> str:
    """Render the comparison tables."""
    lines = [
        f"> **{DISCLAIMER}**",
        "",
        "| Tool | Version | Rule set | Vulnerable fixtures flagged | "
        "Benign fixtures flagged | Proves the exploit | Verifies a fix |",
        "| --- | --- | --- | ---: | ---: | --- | --- |",
        f"| Bandit | `{BANDIT_VERSION}` | default plugins | "
        f"{_flagged(fixtures, bandit_counts, vulnerable=True)} | "
        f"{_flagged(fixtures, bandit_counts, vulnerable=False)} | no | no |",
        f"| Semgrep | `{SEMGREP_VERSION}` | `{SEMGREP_PACK}` "
        f"(sha256 `{SEMGREP_PACK_SHA256[:12]}`) | "
        f"{_flagged(fixtures, semgrep_counts, vulnerable=True)} | "
        f"{_flagged(fixtures, semgrep_counts, vulnerable=False)} | no | no |",
        "| Raksa | #203, commit `00f63aa` | live gate, `gemini-2.5-flash` | "
        "8/8 | 0/6 | yes | yes |",
        "",
        "Raksa runs in #203 (Docker, 5 runs per fixture): detection rate "
        f"{RAKSA_203_SUMMARY['detection_rate']}, false positives "
        f"{RAKSA_203_SUMMARY['false_positives']}, verified patches "
        f"{RAKSA_203_SUMMARY['verified_patches']}.",
        "",
        f"Wall clock on this machine for all 14 fixtures: Bandit {bandit_seconds:.2f} s, "
        f"Semgrep {semgrep_seconds:.2f} s.",
        "",
        "| Fixture | Kind | Class | Bandit (counted) | Semgrep (counted) | Raksa (#203 Docker) |",
        "| --- | --- | --- | --- | --- | ---: |",
    ]
    for fixture in fixtures:
        spec = fixture.spec
        lines.append(
            "| "
            + " | ".join(
                [
                    spec.id,
                    "vulnerable" if spec.vuln_class is not None else "benign",
                    spec.vuln_class or "—",
                    _cell(bandit_counts[spec.id]),
                    _cell(semgrep_counts[spec.id]),
                    RAKSA_203[spec.id],
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n"


def raw_findings_table(
    findings: Sequence[Finding],
    counts: Mapping[str, Mapping[str, FixtureCount]],
) -> str:
    """One row per raw tool finding, with whether it was counted."""
    lines = [
        "| Tool | Rule | Fixture | Location | Counted | Message |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        fixture_id = Path(finding.path).parent.name
        count = counts[finding.tool].get(fixture_id)
        counted = "yes" if count is not None and finding.rule in count.counted_rules else "no"
        message = finding.message.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {finding.tool} | `{finding.rule}` | {fixture_id} | "
            f"`{finding.path}:{finding.line}` | {counted} | {message} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    fixtures = list_fixtures(FIXTURES_DIR)
    sources = {
        fixture.spec.id: (FIXTURES_DIR / fixture.spec.id / "app.py").read_text(encoding="utf-8")
        for fixture in fixtures
    }
    bandit_raw, bandit_seconds = run_bandit(FIXTURES_DIR)
    semgrep_raw, semgrep_seconds = run_semgrep(FIXTURES_DIR)
    bandit = bandit_findings(bandit_raw)
    semgrep = semgrep_findings(semgrep_raw)
    bandit_counts = {
        fixture.spec.id: count_findings(fixture, sources[fixture.spec.id], bandit)
        for fixture in fixtures
    }
    semgrep_counts = {
        fixture.spec.id: count_findings(fixture, sources[fixture.spec.id], semgrep)
        for fixture in fixtures
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "bandit": bandit_raw,
        "semgrep": semgrep_raw,
        "durations_seconds": {"bandit": bandit_seconds, "semgrep": semgrep_seconds},
    }
    (RESULTS_DIR / RESULTS_JSON).write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(render_markdown(fixtures, bandit_counts, semgrep_counts, bandit_seconds, semgrep_seconds))
    print("## Raw findings\n")
    print(
        raw_findings_table(
            [*bandit, *semgrep], {"bandit": bandit_counts, "semgrep": semgrep_counts}
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
