from aicode_verify.cli import main


def test_cli_text_exit_code(capsys) -> None:
    script = "tests/fixtures/bad_import.py"

    assert main([script]) == 1
    output = capsys.readouterr().out
    assert "sqrtt" in output


def test_cli_json(capsys) -> None:
    script = "tests/fixtures/ok.py"

    assert main([script, "--format", "json"]) == 0
    output = capsys.readouterr().out
    assert '"findings": []' in output
