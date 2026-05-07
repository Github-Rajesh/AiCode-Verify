from aicode_verify.cli import main


def test_cli_text_exit_code(capsys) -> None:
    script = "tests/fixtures/bad_import.py"

    assert main([script, "--config", "missing.toml"]) == 1
    output = capsys.readouterr().out
    assert "sqrtt" in output


def test_cli_json(capsys) -> None:
    script = "tests/fixtures/ok.py"

    assert main([script, "--format", "json", "--config", "missing.toml"]) == 0
    output = capsys.readouterr().out
    assert '"findings": []' in output


def test_cli_stdin(capsys, monkeypatch) -> None:
    from io import StringIO
    import sys

    monkeypatch.setattr(sys, "stdin", StringIO("from math import sqrtt\n"))

    assert main(["--stdin", "--format", "json"]) == 1
    output = capsys.readouterr().out
    assert '"rule": "AV002"' in output


def test_cli_explain(capsys) -> None:
    assert main(["--explain", "AV101"]) == 0
    output = capsys.readouterr().out
    assert "unsupported keyword" in output
