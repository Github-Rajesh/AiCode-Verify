from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from ._report import format_report
from ._util import SEVERITY_ORDER
from ._verify import verify


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Semantic checker for AI-generated Python")
    parser.add_argument("files", nargs="+", help="Python files to check")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on", choices=["error", "high", "medium"], default="error")
    args = parser.parse_args(argv)

    exit_code = 0
    all_results = []
    threshold = SEVERITY_ORDER[args.fail_on]

    for filename in args.files:
        path = Path(filename)
        try:
            source = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            exit_code = 1
            continue

        findings = verify(source)
        all_results.append({"file": str(path), "findings": [asdict(item) for item in findings]})

        if any(SEVERITY_ORDER.get(item.severity, 9) <= threshold for item in findings):
            exit_code = 1

        if args.format == "text":
            print(f"\n{path}")
            print(format_report(findings, source))

    if args.format == "json":
        print(json.dumps(all_results, indent=2))

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
