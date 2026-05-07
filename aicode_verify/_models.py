from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Union


@dataclass
class ParsedCode:
    imports: dict[str, tuple[str, int]] = field(default_factory=dict)
    from_imports: dict[str, tuple[str, int]] = field(default_factory=dict)
    from_import_symbols: dict[str, str] = field(default_factory=dict)
    calls: list[tuple[int, str, list[Any], dict[str, Any]]] = field(default_factory=list)
    attr_accesses: list[tuple[int, str, str]] = field(default_factory=list)
    local_functions: dict[str, Any] = field(default_factory=dict)


@dataclass
class ImportFinding:
    lineno: int
    severity: str
    message: str
    suggestion: str = ""
    rule: str = ""
    confidence: str = "high"
    source: str = "import-resolution"


@dataclass
class SignatureFinding:
    lineno: int
    severity: str
    call_expr: str
    message: str
    suggestion: str = ""
    rule: str = ""
    confidence: str = "high"
    source: str = "runtime-signature"


@dataclass
class SecurityFinding:
    lineno: int
    severity: str
    rule: str
    message: str
    suggestion: str = ""
    confidence: str = "medium"
    source: str = "ast-pattern"


Finding = Union[ImportFinding, SignatureFinding, SecurityFinding]
