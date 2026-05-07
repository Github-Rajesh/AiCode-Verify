from __future__ import annotations

import builtins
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

        if isinstance(obj, inspect.Signature):
            sig = obj
        else:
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

        reported_unknown_keyword = False
        if not accepts_var_keyword:
            for kwarg_name in kwargs:
                if kwarg_name not in valid_keyword_params:
                    close = closest_match(kwarg_name, list(valid_keyword_params))
                    reported_unknown_keyword = True
                    findings.append(
                        SignatureFinding(
                            lineno=lineno,
                            severity="error",
                            call_expr=call_name,
                            message=f"{call_name}() does not accept keyword argument '{kwarg_name}'",
                            suggestion=(
                                f"Did you mean '{close}'?"
                                if close
                                else _valid_keyword_suggestion(valid_keyword_params)
                            ),
                            rule="AV101",
                        )
                    )

        if reported_unknown_keyword:
            continue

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
                        rule="AV102",
                    )
                )

    return findings


def build_namespace(parsed: ParsedCode) -> dict[str, Any]:
    namespace: dict[str, Any] = {
        name: getattr(builtins, name)
        for name in (
            "open",
            "len",
            "range",
            "dict",
            "list",
            "sum",
            "sorted",
            "print",
            "isinstance",
            "issubclass",
            "zip",
            "map",
            "filter",
            "enumerate",
        )
    }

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
        imported_name = parsed.from_import_symbols.get(name, name)
        if hasattr(mod, imported_name):
            namespace[name] = getattr(mod, imported_name)

    for name, node in parsed.local_functions.items():
        namespace[name] = local_function_signature(node)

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

    return obj if callable(obj) or isinstance(obj, inspect.Signature) else None


def _placeholder_args(count: int) -> list[object]:
    return [object() for _ in range(count)]


def _placeholder_kwargs(kwargs: dict[str, Any]) -> dict[str, object]:
    return {name: object() for name in kwargs}


def _valid_keyword_suggestion(valid_keyword_params: set[str]) -> str:
    if not valid_keyword_params:
        return "This callable does not accept keyword arguments"
    return f"Valid kwargs: {', '.join(sorted(valid_keyword_params))}"


def local_function_signature(node: Any) -> inspect.Signature:
    args = node.args
    parameters: list[inspect.Parameter] = []
    defaults = list(args.defaults)
    default_offset = len(args.posonlyargs) + len(args.args) - len(defaults)

    for index, arg in enumerate(args.posonlyargs):
        default = _default_for(index, default_offset, defaults)
        parameters.append(
            inspect.Parameter(
                arg.arg,
                inspect.Parameter.POSITIONAL_ONLY,
                default=default,
                annotation=inspect.Parameter.empty,
            )
        )

    positional_start = len(args.posonlyargs)
    for index, arg in enumerate(args.args, start=positional_start):
        default = _default_for(index, default_offset, defaults)
        parameters.append(
            inspect.Parameter(
                arg.arg,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                default=default,
                annotation=inspect.Parameter.empty,
            )
        )

    if args.vararg is not None:
        parameters.append(
            inspect.Parameter(
                args.vararg.arg,
                inspect.Parameter.VAR_POSITIONAL,
                default=inspect.Parameter.empty,
                annotation=inspect.Parameter.empty,
            )
        )

    kw_defaults = args.kw_defaults
    for index, arg in enumerate(args.kwonlyargs):
        default_node = kw_defaults[index]
        default = inspect.Parameter.empty if default_node is None else object()
        parameters.append(
            inspect.Parameter(
                arg.arg,
                inspect.Parameter.KEYWORD_ONLY,
                default=default,
                annotation=inspect.Parameter.empty,
            )
        )

    if args.kwarg is not None:
        parameters.append(
            inspect.Parameter(
                args.kwarg.arg,
                inspect.Parameter.VAR_KEYWORD,
                default=inspect.Parameter.empty,
                annotation=inspect.Parameter.empty,
            )
        )

    return inspect.Signature(parameters, return_annotation=inspect.Signature.empty)


def _default_for(index: int, default_offset: int, defaults: list[Any]) -> object:
    default_index = index - default_offset
    if default_index < 0:
        return inspect.Parameter.empty
    return object() if default_index < len(defaults) else inspect.Parameter.empty
