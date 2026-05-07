from __future__ import annotations

from ._models import Finding, ImportFinding
from ._parser import parse_code
from ._report import sort_findings
from ._resolver import resolve_imports
from ._security import scan_security
from ._signatures import check_signatures
from ._rules import normalize_rule


def verify(source: str, ignore: list[str] | None = None) -> list[Finding]:
    try:
        parsed = parse_code(source)
    except SyntaxError as exc:
        return [
            ImportFinding(
                lineno=exc.lineno or 0,
                severity="error",
                message=f"Syntax error: {exc.msg}",
                rule="AV000",
            )
        ]

    findings: list[Finding] = []
    findings.extend(resolve_imports(parsed))
    findings.extend(check_signatures(parsed))
    findings.extend(scan_security(source, parsed))
    return sort_findings(filter_ignored_findings(source, findings, ignore or []))


def filter_ignored_findings(source: str, findings: list[Finding], ignore: list[str]) -> list[Finding]:
    global_ignored = {normalize_rule(rule) for rule in ignore}
    line_ignores = _line_ignores(source)
    kept: list[Finding] = []

    for finding in findings:
        rule = normalize_rule(getattr(finding, "rule", ""))
        if rule in global_ignored:
            continue
        ignored_here = line_ignores.get(finding.lineno, set())
        if "*" in ignored_here or rule in ignored_here:
            continue
        kept.append(finding)

    return kept


def _line_ignores(source: str) -> dict[int, set[str]]:
    ignores: dict[int, set[str]] = {}
    for lineno, line in enumerate(source.splitlines(), start=1):
        marker = "aicode-verify: ignore"
        if marker not in line:
            continue
        comment = line.split(marker, 1)[1].strip()
        target_line = lineno
        if comment.startswith("-next-line"):
            target_line = lineno + 1
            comment = comment[len("-next-line") :].strip()
        elif line.lstrip().startswith("#"):
            target_line = lineno + 1

        rules = {normalize_rule(part) for part in comment.replace(",", " ").split() if part}
        ignores[target_line] = rules or {"*"}
    return ignores
