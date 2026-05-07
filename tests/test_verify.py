from aicode_verify import verify


def messages(source: str) -> list[str]:
    return [finding.message for finding in verify(source)]


def test_missing_module() -> None:
    found = messages("import definitely_missing_package_xyz\n")

    assert any("not installed" in message for message in found)


def test_missing_from_import_symbol() -> None:
    found = messages("from math import sqrtt\n")

    assert any("'sqrtt' does not exist in 'math'" in message for message in found)


def test_unknown_keyword_for_direct_call() -> None:
    found = messages("import math\nmath.sqrt(value=4)\n")

    assert any("Unknown keyword argument 'value'" in message for message in found)


def test_missing_required_arg_for_direct_call() -> None:
    found = messages("from json import loads\nloads()\n")

    assert any("missing" in message.lower() for message in found)


def test_security_findings() -> None:
    found = messages(
        """
import subprocess
password = "super-secret"
eval("1 + 1")
subprocess.run("echo hi", shell=True)
"""
    )

    assert any("code injection" in message for message in found)
    assert any("Hardcoded secret" in message for message in found)
    assert any("shell=True" in message for message in found)
