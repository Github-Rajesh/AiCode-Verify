from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from dataclasses import asdict
from pathlib import Path

from ._config import load_config
from ._report import format_report
from ._rules import RULE_EXPLANATIONS, normalize_rule
from ._util import SEVERITY_ORDER
from ._verify import verify

DEFAULT_EXCLUDES = [".git/**", ".venv/**", "venv/**", "build/**", "dist/**", "**/__pycache__/**"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Semantic checker for AI-generated Python")
    parser.add_argument("paths", nargs="*", help="Python files or directories to check")
    parser.add_argument("--config", help="Path to pyproject.toml config")
    parser.add_argument("--stdin", action="store_true", help="Read Python source from stdin")
    parser.add_argument("--format", choices=["text", "json"], default=None)
    parser.add_argument("--fail-on", choices=["error", "high", "medium"], default=None)
    parser.add_argument("--ignore", action="append", default=[], help="Ignore a rule ID or rule name")
    parser.add_argument("--explain", help="Explain a rule ID and exit")
    args = parser.parse_args(argv)

    if args.explain:
        rule = normalize_rule(args.explain)
        explanation = RULE_EXPLANATIONS.get(rule)
        if explanation is None:
            print(f"No explanation found for {args.explain}", file=sys.stderr)
            return 1
        print(f"{rule}: {explanation}")
        return 0

    config = load_config(args.config)
    output_format = args.format or config.output_format
    fail_on = args.fail_on or config.fail_on
    ignore = [*config.ignore, *(_split_ignores(args.ignore))]
    excludes = [*DEFAULT_EXCLUDES, *config.exclude]

    exit_code = 0
    all_results = []
    threshold = SEVERITY_ORDER[fail_on]

    if args.stdin:
        source = sys.stdin.read()
        findings = verify(source, ignore=ignore)
        all_results.append({"file": "<stdin>", "findings": [asdict(item) for item in findings]})
        if any(SEVERITY_ORDER.get(item.severity, 9) <= threshold for item in findings):
            exit_code = 1
        if output_format == "text":
            print(format_report(findings, source))
        else:
            print(json.dumps(all_results, indent=2))
        return exit_code

    paths = list(_iter_python_files(args.paths or ["."], excludes))
    if not paths:
        print("No Python files found", file=sys.stderr)
        return 0

    for path in paths:
        try:
            source = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            exit_code = 1
            continue

        findings = verify(source, ignore=ignore)
        all_results.append({"file": str(path), "findings": [asdict(item) for item in findings]})

        if any(SEVERITY_ORDER.get(item.severity, 9) <= threshold for item in findings):
            exit_code = 1

        if output_format == "text":
            print(f"\n{path}")
            print(format_report(findings, source))

    if output_format == "json":
        print(json.dumps(all_results, indent=2))

    return exit_code


def _iter_python_files(inputs: list[str], excludes: list[str]):
    seen: set[Path] = set()
    for item in inputs:
        path = Path(item)
        if path.is_dir():
            candidates = path.rglob("*.py")
        else:
            candidates = [path]
        for candidate in candidates:
            if candidate in seen or candidate.suffix != ".py" or _is_excluded(candidate, excludes):
                continue
            seen.add(candidate)
            yield candidate


def _is_excluded(path: Path, excludes: list[str]) -> bool:
    normalized = path.as_posix()
    return any(fnmatch.fnmatch(normalized, pattern) for pattern in excludes)


def _split_ignores(values: list[str]) -> list[str]:
    rules: list[str] = []
    for value in values:
        rules.extend(normalize_rule(item) for item in value.replace(",", " ").split() if item)
    return rules


if __name__ == "__main__":
    raise SystemExit(main())
