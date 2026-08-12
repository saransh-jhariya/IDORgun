"""Smoke tests for the Phase 0 CLI surface."""

from typer.testing import CliRunner

from authbypass.cli import app

runner = CliRunner()


def test_root_help_lists_documented_top_level_commands() -> None:
    """Root help should expose every top-level command from COMMANDS.md."""
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    for command in [
        "init",
        "import",
        "config",
        "auth",
        "discover",
        "analyze",
        "test",
        "workflow",
        "matrix",
        "report",
        "interactive",
        "debug",
        "monitor",
        "detector",
    ]:
        assert command in result.output


def test_nested_command_help_is_discoverable() -> None:
    """Representative nested commands should show their documented subcommands."""
    checks = {
        ("import", "--help"): ["burp", "har", "postman"],
        ("auth", "--help"): ["add", "test"],
        ("config", "--help"): ["validate"],
        ("test", "--help"): ["endpoint"],
        ("workflow", "--help"): ["create", "test"],
        ("matrix", "--help"): ["create"],
        ("debug", "--help"): ["request"],
        ("monitor", "--help"): ["rate-limits"],
        ("detector", "--help"): ["add"],
    }

    for args, expected_commands in checks.items():
        result = runner.invoke(app, list(args))

        assert result.exit_code == 0
        for command in expected_commands:
            assert command in result.output
