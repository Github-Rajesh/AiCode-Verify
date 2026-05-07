from __future__ import annotations

from ._models import Finding
from ._util import SEVERITY_ICONS, SEVERITY_ORDER


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.lineno))


def format_report(findings: list[Finding], source: str = "") -> str:
    if not findings:
        return "OK No issues found"

    lines = source.splitlines() if source else []
    out: list[str] = []

    for finding in findings:
        icon = SEVERITY_ICONS.get(finding.severity, ".")
        rule = getattr(finding, "rule", "")
        prefix = f"{rule} " if rule else ""
        out.append(
            f"  {icon} {prefix}[{finding.severity.upper():8}] line {finding.lineno}: {finding.message}"
        )
        suggestion = getattr(finding, "suggestion", "")
        if suggestion:
            out.append(f"             -> {suggestion}")
        if lines and 0 < finding.lineno <= len(lines):
            out.append(f"             {lines[finding.lineno - 1].strip()}")

    out.append(f"\n{len(findings)} issue(s) found")
    return "\n".join(out)
