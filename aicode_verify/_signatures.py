from __future__ import annotations

import importlib
import inspect
from typing import Any

from ._models import ParsedCode, SignatureFinding
from ._util import closest_match


def check_signatures(parsed: ParsedCode) -> list[SignatureFinding]:
    findings: list[SignatureFinding] = []
    namespace = build_namespace(parsed)

    for lineno, call_name, args, kwargs in parsed.calls:
        obj = resolve_call(call_name, namespace)
        if obj is None:
            continue

        try:
            sig = inspect.signature(obj)
        except (TypeError, ValueError):
            continue

        parameters = sig.parameters
        accepts_var_keyword = any(
            param.kind is inspect.Parameter.VAR_KEYWORD for param in parameters.values()
        )
        valid_keyword_params = {
            name
            for name, param in parameters.items()
            if param.kind
            in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
                inspect.Parameter.VAR_KEYWORD,
            )
        }

        if not accepts_var_keyword:
            for kwarg_name in kwargs:
                if kwarg_name not in valid_keyword_params:
                    close = closest_match(kwarg_name, list(valid_keyword_params))
                    findings.append(
                        SignatureFinding(
                            lineno=lineno,
                            severity="error",
                            call_expr=call_name,
                            message=f"Unknown keyword argument '{kwarg_name}'",
                            suggestion=(
                                f"Did you mean '{close}'?"
                                if close
                                else _valid_keyword_suggestion(valid_keyword_params)
                            ),
                        )
                    )

        try:
            sig.bind(*_placeholder_args(len(args)), **_placeholder_kwargs(kwargs))
        except TypeError as exc:
            message = str(exc)
            if "missing a required argument" in message or "missing" in message:
                findings.append(
                    SignatureFinding(
                        lineno=lineno,
                        severity="error",
                        call_expr=call_name,
                        message=message,
                    )
                )

    return findings


def build_namespace(parsed: ParsedCode) -> dict[str, Any]:
    namespace: dict[str, Any] = {}

    for alias, (module, _lineno) in parsed.imports.items():
        try:
            namespace[alias] = importlib.import_module(module)
        except ImportError:
            continue

    for name, (module, _lineno) in parsed.from_imports.items():
        if module.startswith("."):
            continue

        try:
            mod = importlib.import_module(module)
        except ImportError:
            continue
        if hasattr(mod, name):
            namespace[name] = getattr(mod, name)

    return namespace


def resolve_call(call_name: str, namespace: dict[str, Any]) -> Any | None:
    parts = call_name.split(".")
    obj = namespace.get(parts[0])
    if obj is None:
        return None

    for attr in parts[1:]:
        obj = getattr(obj, attr, None)
        if obj is None:
            return None

    return obj if callable(obj) else None


def _placeholder_args(count: int) -> list[object]:
    return [object() for _ in range(count)]


def _placeholder_kwargs(kwargs: dict[str, Any]) -> dict[str, object]:
    return {name: object() for name in kwargs}


def _valid_keyword_suggestion(valid_keyword_params: set[str]) -> str:
    if not valid_keyword_params:
        return "This callable does not accept keyword arguments"
    return f"Valid kwargs: {', '.join(sorted(valid_keyword_params))}"
