from __future__ import annotations

import importlib
import importlib.util

from ._models import ImportFinding, ParsedCode
from ._util import closest_match


def resolve_imports(parsed: ParsedCode) -> list[ImportFinding]:
    findings: list[ImportFinding] = []

    for _alias, (module, lineno) in parsed.imports.items():
        top = module.split(".")[0]
        if importlib.util.find_spec(top) is None:
            findings.append(
                ImportFinding(
                    lineno=lineno,
                    severity="error",
                    message=f"Module '{top}' is not installed in this environment",
                    suggestion=f"Install the package that provides '{top}'",
                )
            )
            continue

        if importlib.util.find_spec(module) is None:
            findings.append(
                ImportFinding(
                    lineno=lineno,
                    severity="error",
                    message=f"Module '{module}' cannot be resolved",
                    suggestion=f"Check the import path under '{top}'",
                )
            )

    for name, (module, lineno) in parsed.from_imports.items():
        if module.startswith("."):
            continue

        top = module.split(".")[0]
        if importlib.util.find_spec(top) is None:
            findings.append(
                ImportFinding(
                    lineno=lineno,
                    severity="error",
                    message=f"Module '{top}' is not installed in this environment",
                    suggestion=f"Install the package that provides '{top}'",
                )
            )
            continue

        try:
            mod = importlib.import_module(module)
        except ImportError as exc:
            findings.append(
                ImportFinding(
                    lineno=lineno,
                    severity="error",
                    message=f"Cannot import '{module}': {exc}",
                )
            )
            continue

        if name != "*" and not hasattr(mod, name):
            real_names = dir(mod)
            close = closest_match(name, real_names)
            findings.append(
                ImportFinding(
                    lineno=lineno,
                    severity="error",
                    message=f"'{name}' does not exist in '{module}'",
                    suggestion=f"Did you mean '{close}'?" if close else "",
                )
            )

    return findings
