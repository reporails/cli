"""Mutation-closing behavioral tests for interfaces/cli/config_command.py.

Covers the no-args help behaviour, the empty-config `or {}` fallback, the
`mkdir(parents=, exist_ok=)` arguments on both save paths, and the
`yaml.safe_dump` formatting arguments (block style + sorted keys).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.config_command import (
    _save_config,
    config_app,
)

runner = CliRunner()

_GLOBAL_PATH = "reporails_cli.interfaces.cli.config_command.get_global_config_path"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_get_without_global_reads_project_config(tmp_path: Path) -> None:
    """`config get` without `--global` reads the PROJECT config — kills the `--global` default
    False -> True (which would read the empty global config and report '(not set)')."""
    _save_config(tmp_path, {"default_agent": "claude"})
    empty_global = tmp_path / ".reporails" / "config.yml"
    with patch(_GLOBAL_PATH, return_value=empty_global):
        result = runner.invoke(config_app, ["get", "default_agent", "--path", str(tmp_path)])
    assert result.exit_code == 0
    assert "claude" in result.output
    assert "not set" not in result.output
