from aicode_verify._parser import parse_code


def test_parse_imports_and_calls() -> None:
    parsed = parse_code(
        """
import pandas as pd
from pathlib import Path

pd.read_csv("x.csv")
Path("x")
"""
    )

    assert parsed.imports["pd"][0] == "pandas"
    assert parsed.from_imports["Path"][0] == "pathlib"
    assert parsed.from_import_symbols["Path"] == "Path"
    assert (5, "pd.read_csv") == parsed.calls[0][:2]
    assert (6, "Path") == parsed.calls[1][:2]
