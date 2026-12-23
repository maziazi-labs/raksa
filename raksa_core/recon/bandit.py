"""Stage 1: run Bandit over the bundle and map its findings.

Bandit is used as a library, never as a subprocess. The measurement:
Bandit 1.9.4 and CPython 3.12.13 on macOS 25.6.0 (arm64), a bundle of 4
files and 849 lines, 20 runs per path. Library: p50 98 ms, best 62 ms.
Subprocess with `-f json`: p50 815 ms, best 419 ms. The subprocess is 8
times slower at the median and 7 times slower at the best run. The machine
was shared, so the absolute numbers move; the order never did.

Two rules from the issue shape this module:

* the scan reads the bundle and nothing else. The bundle is written to a
  temporary directory that this module owns, Bandit never sees the working
  directory of the user, and no configuration file of the target is read.
* a `# nosec` comment and a `.bandit` file in the target hide nothing. The
  manager runs with `ignore_nosec=True` and Bandit gets its own default
  configuration, so neither the comment nor the file can switch a finding
  off.

The temporary directory holds the code of the target while the scan runs. It
comes from `tempfile`, it is gone when the scan ends, and every path of the
bundle is checked before anything is written: a key that is absolute or that
climbs out of the target is refused instead of written.

The scan either covers the whole bundle or it raises `BanditScanError`. A
file that could not be scanned is never a file without findings, because a
check that did not run must not look like a check that passed.

The message of a finding is the message of Bandit, and Bandit quotes the
literal it found: a hardcoded password, for example. A finding therefore
carries a piece of the source of the target. Whoever writes a finding to a
log or to a report runs it through the `Redactor` of the scan first.
"""

from __future__ import annotations

import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Protocol, cast

import bandit.core.config  # type: ignore[import-untyped]
import bandit.core.manager  # type: ignore[import-untyped]

from raksa_core.logging import get_logger
from raksa_core.schemas import BanditFinding, Severity, SinkInfo, TargetBundle

LOGGER = get_logger("core.recon")

_PYTHON_SUFFIXES = (".py", ".pyw")
"""The suffixes Bandit scans. Every other file of the bundle is left alone."""

_SEVERITY: dict[str, Severity] = {
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNDEFINED": "LOW",
}
"""How the Bandit scale maps onto the shared one.

Bandit knows `UNDEFINED`, the shared contract does not. It becomes `LOW`: the
finding stays visible, it is never dropped.
"""


class BanditScanError(Exception):
    """The scan could not cover the whole bundle.

    Raised when a file of the bundle could not be handed to Bandit: a path
    that leaves the target, a file that could not be written, or a file that
    Bandit could not parse. The caller turns this error into a degraded
    result, because a scan that skipped a file must never look like a scan
    that found nothing.
    """


class _Finding(Protocol):
    """The part of a Bandit finding that this module reads.

    Bandit ships no type information, so the shape it hands over is spelled
    out here. A finding that grows a field does not change this contract.
    """

    fname: str
    lineno: int | None
    test_id: str
    severity: str
    confidence: str
    text: str


def scan_bandit(bundle: TargetBundle, sinks: Iterable[SinkInfo] = ()) -> list[BanditFinding]:
    """Return every Bandit finding of the bundle.

    The bundle is scanned as it is: the working directory of the user is
    never read, a `# nosec` comment in the target does not hide a finding and
    a `.bandit` file in the target is not read at all.

    A finding that sits on the same line as one of our own sinks is dropped:
    our sink already carries the vulnerability class and the handler, so the
    Bandit finding on that line is the same problem twice.

    The findings are sorted by file, line and test id, so the same bundle
    always gives the same list.

    Raises `BanditScanError` when the bundle could not be scanned as a
    whole. A bundle that holds no Python file gives no finding.
    """
    files = _python_files(bundle.files)
    if not files:
        LOGGER.warning("the bundle holds no Python file, bandit has nothing to scan")
        return []
    with tempfile.TemporaryDirectory(prefix="raksa-bandit-") as directory:
        root = Path(directory)
        written = _write_bundle(files, root)
        issues = _run_bandit(written)
    findings = _to_findings(issues, written)
    findings = _drop_own_sinks(findings, sinks)
    return sorted(findings, key=_order)


def _python_files(files: Mapping[str, str]) -> dict[str, str]:
    """The files of the bundle that Bandit can scan."""
    return {
        name: content for name, content in sorted(files.items()) if name.endswith(_PYTHON_SUFFIXES)
    }


def _write_bundle(files: Mapping[str, str], root: Path) -> dict[str, Path]:
    """Write the bundle below `root` and return the path of every file.

    A key that does not stay inside the target is refused: the scan must not
    write outside the directory it owns. A file that cannot be written is an
    error, not a file without findings.
    """
    written: dict[str, Path] = {}
    for name, content in files.items():
        relative = _safe_relative_path(name)
        if relative is None:
            raise BanditScanError(f"{name!r} does not stay inside the target")
        path = root / relative
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        except OSError as exc:
            # Two keys of the bundle can fight over one path, and a name can
            # be too long for the file system.
            raise BanditScanError(f"{name!r} cannot be written: {exc.strerror}") from exc
        except UnicodeError as exc:
            # The content of a file can hold a character that no file system
            # accepts. The character itself stays out of the message.
            raise BanditScanError(f"{name!r} cannot be written as UTF-8") from exc
        written[name] = path
    return written


def _safe_relative_path(name: str) -> Path | None:
    """The bundle path as a relative path, or `None` when it escapes.

    An absolute path, a path with a drive, a path that climbs out with `..`
    and a path with a null byte are all refused. A bundle is data: it never
    decides where the scan writes.
    """
    if not name or "\x00" in name:
        return None
    candidate = Path(name)
    if candidate.is_absolute() or candidate.drive or candidate.root:
        return None
    if any(part == ".." for part in candidate.parts):
        return None
    return candidate


def _run_bandit(written: Mapping[str, Path]) -> list[_Finding]:
    """Scan the written files with Bandit and return the raw findings.

    The manager gets the default configuration of Bandit, so no config file
    of the target is read, and `ignore_nosec` is on, so a `# nosec` comment
    in the target hides nothing.

    A file that Bandit could not read is an error: the bundle was not
    scanned as a whole.
    """
    manager = bandit.core.manager.BanditManager(
        bandit.core.config.BanditConfig(),
        agg_type="file",
        ignore_nosec=True,
    )
    manager.discover_files([str(path) for path in written.values()])
    manager.run_tests()
    skipped = manager.get_skipped()
    if skipped:
        names = ", ".join(_bundle_key(str(name), written) for name, _ in skipped)
        raise BanditScanError(f"bandit could not scan {names}")
    return cast("list[_Finding]", manager.get_issue_list())


def _bundle_key(fname: str, written: Mapping[str, Path]) -> str:
    """The bundle key of a file Bandit worked on.

    Bandit only knows the path it was given, which is a path in the
    temporary directory. The caller gets the key of the bundle instead, so
    the path of the scan never reaches a report.
    """
    known = {str(path): name for name, path in written.items()}
    return known.get(fname, fname)


def _to_findings(issues: Iterable[_Finding], written: Mapping[str, Path]) -> list[BanditFinding]:
    """Map the raw Bandit findings onto the shared contract."""
    names = {path: name for name, path in written.items()}
    findings: list[BanditFinding] = []
    for issue in issues:
        name = names.get(Path(issue.fname))
        if name is None:
            LOGGER.error("bandit reported %s, which is not part of the bundle", issue.fname)
            continue
        if issue.lineno is None:
            LOGGER.error("bandit reported %s without a line, dropped", issue.test_id)
            continue
        findings.append(
            BanditFinding(
                file=name,
                line=issue.lineno,
                test_id=issue.test_id,
                severity=_severity(issue.severity),
                confidence=_severity(issue.confidence),
                message=issue.text,
            )
        )
    return findings


def _severity(value: str) -> Severity:
    """Map a Bandit severity or confidence onto the shared scale."""
    mapped = _SEVERITY.get(value.upper())
    if mapped is None:
        LOGGER.warning("unknown bandit severity %r, reported as LOW", value)
        return "LOW"
    return mapped


def _drop_own_sinks(
    findings: list[BanditFinding], sinks: Iterable[SinkInfo]
) -> list[BanditFinding]:
    """Drop the findings that sit on the line of one of our own sinks."""
    own = {(sink.file, sink.line) for sink in sinks}
    if not own:
        return findings
    return [finding for finding in findings if (finding.file, finding.line) not in own]


def _order(finding: BanditFinding) -> tuple[str, int, str]:
    """The sort key of a finding: file, then line, then test id."""
    return (finding.file, finding.line, finding.test_id)
