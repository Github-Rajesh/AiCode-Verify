from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Union


@dataclass
class ParsedCode:
    imports: dict[str, tuple[str, int]] = field(default_factory=dict)
    from_imports: dict[str, tuple[str, int]] = field(default_factory=dict)
    calls: list[tuple[int, str, list[Any], dict[str, Any]]] = field(default_factory=list)
    attr_accesses: list[tuple[int, str, str]] = field(default_factory=list)


@dataclass
class ImportFinding:
    lineno: int
    severity: str
    message: str
    suggestion: str = ""


@dataclass
class SignatureFinding:
    lineno: int
    severity: str
    call_expr: str
    message: str
    suggestion: str = ""


@dataclass
class SecurityFinding:
    lineno: int
    severity: str
    rule: str
    message: str
    suggestion: str = ""


Finding = Union[ImportFinding, SignatureFinding, SecurityFinding]
