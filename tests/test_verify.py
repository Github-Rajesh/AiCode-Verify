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

    assert any("does not accept keyword argument 'value'" in message for message in found)
    assert not any("missing a required argument" in message for message in found)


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


def test_rule_ids_are_stable() -> None:
    findings = verify("from math import sqrtt\n")

    assert findings[0].rule == "AV002"


def test_ignore_comment_suppresses_rule() -> None:
    findings = verify(
        """
# aicode-verify: ignore-next-line AV203
api_key = "fake-test-key"
"""
    )

    assert findings == []


def test_global_ignore_suppresses_rule_name() -> None:
    findings = verify("import hashlib\nhashlib.md5(b'data')\n", ignore=["weak-hash"])

    assert findings == []


def test_alias_aware_security_checks() -> None:
    found = messages(
        """
import subprocess as sp
from subprocess import run as srun
import pickle as p
from pickle import load as pload

sp.run("ls", shell=True)
srun("ls", shell=True)
p.load(file)
pload(file)
"""
    )

    assert sum("shell=True" in message for message in found) == 2
    assert sum("pickle deserialization" in message for message in found) == 2


def test_local_function_signature_check() -> None:
    found = messages(
        """
def build_url(base, path):
    return f"{base}/{path}"

build_url(base="https://example.com")
"""
    )

    assert any("missing a required argument: 'path'" in message for message in found)


def test_builtin_signature_check() -> None:
    found = messages("open()\n")

    assert any("missing a required argument" in message.lower() for message in found)
