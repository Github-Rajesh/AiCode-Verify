from __future__ import annotations

from ._models import Finding, ImportFinding
from ._parser import parse_code
from ._report import sort_findings
from ._resolver import resolve_imports
from ._security import scan_security
from ._signatures import check_signatures


def verify(source: str) -> list[Finding]:
    try:
        parsed = parse_code(source)
    except SyntaxError as exc:
        return [
            ImportFinding(
                lineno=exc.lineno or 0,
                severity="error",
                message=f"Syntax error: {exc.msg}",
            )
        ]

    findings: list[Finding] = []
    findings.extend(resolve_imports(parsed))
    findings.extend(check_signatures(parsed))
    findings.extend(scan_security(source))
    return sort_findings(findings)
