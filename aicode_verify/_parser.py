from __future__ import annotations

import ast

from ._models import ParsedCode


class CodeParser(ast.NodeVisitor):
    def __init__(self) -> None:
        self.result = ParsedCode()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".")[0]
            self.result.imports[local_name] = (alias.name, node.lineno)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is None:
            return
        module = f"{'.' * node.level}{node.module}" if node.level else node.module
        for alias in node.names:
            local_name = alias.asname or alias.name
            self.result.from_imports[local_name] = (module, node.lineno)
            self.result.from_import_symbols[local_name] = alias.name
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        kwargs = {kw.arg: kw for kw in node.keywords if kw.arg}
        call_name = self._call_name(node.func)
        if call_name:
            self.result.calls.append((node.lineno, call_name, node.args, kwargs))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.value, ast.Name):
            self.result.attr_accesses.append((node.lineno, node.value.id, node.attr))
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.result.local_functions[node.name] = node
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.result.local_functions[node.name] = node
        self.generic_visit(node)

    @staticmethod
    def _call_name(node: ast.expr) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            try:
                return f"{ast.unparse(node.value)}.{node.attr}"
            except Exception:
                return None
        return None


def parse_code(source: str) -> ParsedCode:
    tree = ast.parse(source)
    parser = CodeParser()
    parser.visit(tree)
    return parser.result
