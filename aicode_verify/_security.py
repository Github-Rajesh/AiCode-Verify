from __future__ import annotations

import ast
import re

from ._models import ParsedCode, SecurityFinding


SECRET_NAMES = re.compile(r"(password|passwd|secret|api_key|token|auth|credential)", re.IGNORECASE)
SQL_WORDS = re.compile(r"(SELECT|INSERT|UPDATE|DELETE|DROP)\s", re.IGNORECASE)


class SecurityScanner(ast.NodeVisitor):
    def __init__(self, parsed: ParsedCode | None = None) -> None:
        self.findings: list[SecurityFinding] = []
        self.aliases = _build_aliases(parsed)

    def visit_Call(self, node: ast.Call) -> None:
        name = self._normalize_name(_node_name(node.func))

        if name in {"eval", "exec", "compile"}:
            self.findings.append(
                SecurityFinding(
                    lineno=node.lineno,
                    severity="critical",
                    rule="AV201",
                    message=f"Use of '{name}' is a code injection risk",
                    suggestion="Use ast.literal_eval() for safe expression evaluation",
                )
            )

        if name in {"subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "subprocess.run"}:
            if _has_truthy_keyword(node, "shell"):
                self.findings.append(
                    SecurityFinding(
                        lineno=node.lineno,
                        severity="high",
                        rule="AV202",
                        message="subprocess with shell=True enables shell injection",
                        suggestion="Pass a list of arguments instead: subprocess.run(['cmd', 'arg'])",
                    )
                )

        if name in {"os.system", "os.popen"}:
            self.findings.append(
                SecurityFinding(
                    lineno=node.lineno,
                    severity="high",
                    rule="AV202",
                    message=f"{name} passes commands through a shell",
                    suggestion="Use subprocess.run([...], shell=False)",
                )
            )

        if name in {"pickle.loads", "pickle.load"}:
            self.findings.append(
                SecurityFinding(
                    lineno=node.lineno,
                    severity="critical",
                    rule="AV205",
                    message="pickle deserialization can execute arbitrary code",
                    suggestion="Use json, msgpack, or protobuf for data serialization",
                )
            )

        if name in {"hashlib.md5", "hashlib.sha1"}:
            self.findings.append(
                SecurityFinding(
                    lineno=node.lineno,
                    severity="medium",
                    rule="AV206",
                    message=f"{name}() is cryptographically broken for security use",
                    suggestion="Use hashlib.sha256() or hashlib.sha3_256() instead",
                )
            )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_secret_assignment(target, node.value, node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_secret_assignment(node.target, node.value, node.lineno)
        self.generic_visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        try:
            src = ast.unparse(node)
        except Exception:
            src = ""
        if SQL_WORDS.search(src):
            self.findings.append(
                SecurityFinding(
                    lineno=node.lineno,
                    severity="high",
                    rule="AV204",
                    message="SQL query built with f-string; possible injection surface",
                    suggestion="Use parameterized queries",
                )
            )
        self.generic_visit(node)

    def _check_secret_assignment(self, target: ast.expr, value: ast.expr, lineno: int) -> None:
        name = _target_name(target)
        if name is None or SECRET_NAMES.search(name) is None:
            return
        if isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) > 4:
            self.findings.append(
                SecurityFinding(
                    lineno=lineno,
                    severity="high",
                    rule="AV203",
                    message=f"Hardcoded secret in variable '{name}'",
                    suggestion="Use environment variables or a secrets manager",
                )
            )

    def _normalize_name(self, name: str) -> str:
        parts = name.split(".")
        if not parts:
            return name
        root = parts[0]
        if root not in self.aliases:
            return name
        replacement = self.aliases[root]
        return ".".join([replacement, *parts[1:]])


def scan_security(source: str, parsed: ParsedCode | None = None) -> list[SecurityFinding]:
    scanner = SecurityScanner(parsed)
    scanner.visit(ast.parse(source))
    return scanner.findings


def _node_name(node: ast.expr) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _has_truthy_keyword(node: ast.Call, keyword: str) -> bool:
    for kw in node.keywords:
        if kw.arg == keyword and isinstance(kw.value, ast.Constant):
            return bool(kw.value.value)
    return False


def _target_name(target: ast.expr) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _build_aliases(parsed: ParsedCode | None) -> dict[str, str]:
    if parsed is None:
        return {}

    aliases: dict[str, str] = {}
    for alias, (module, _lineno) in parsed.imports.items():
        aliases[alias] = module
    for alias, (module, _lineno) in parsed.from_imports.items():
        if module.startswith("."):
            continue
        imported_name = parsed.from_import_symbols.get(alias, alias)
        aliases[alias] = f"{module}.{imported_name}"
    return aliases
