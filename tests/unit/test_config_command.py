"""Unit tests for ails config set/get/list with --global flag."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from typer.testing import CliRunner

from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.interfaces.cli.config_command import config_app

runner = CliRunner()


def _write_global_config(global_home: Path, content: str) -> Path:
    config_path = global_home / "config.yml"
    global_home.mkdir(parents=True, exist_ok=True)
    config_path.write_text(content, encoding="utf-8")
    return config_path


class TestGlobalSet:
    """Test config set --global."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_writes_to_home_config(self, tmp_path: Path) -> None:
        global_home = tmp_path / ".reporails"
        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["set", "--global", "default_agent", "claude"])
        assert result.exit_code == 0
        assert "global" in result.output
        data = yaml.safe_load((global_home / "config.yml").read_text())
        assert data["default_agent"] == "claude"

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_rejects_non_global_key(self) -> None:
        result = runner.invoke(config_app, ["set", "--global", "tier", "pro"])
        assert result.exit_code == 2
        assert "Unknown config key" in result.output

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_rejects_unknown_key(self) -> None:
        result = runner.invoke(config_app, ["set", "--global", "bogus", "val"])
        assert result.exit_code == 2
        assert "Unknown config key" in result.output


class TestGlobalGet:
    """Test config get --global."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_not_set(self, tmp_path: Path) -> None:
        global_home = tmp_path / ".reporails"
        global_home.mkdir(parents=True)
        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["get", "--global", "default_agent"])
        assert result.exit_code == 0
        assert "not set" in result.output


class TestGlobalList:
    """Test config list --global."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_empty_global(self, tmp_path: Path) -> None:
        global_home = tmp_path / ".reporails"
        global_home.mkdir(parents=True)
        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["list", "--global"])
        assert result.exit_code == 0
        assert "No global configuration set" in result.output


class TestConfigEdgeCases:
    """Edge cases for config commands."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_set_overwrites_existing_value(self, tmp_path: Path) -> None:
        """Setting a key twice should persist the second value, not the first."""
        global_home = tmp_path / ".reporails"
        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            runner.invoke(config_app, ["set", "--global", "default_agent", "claude"])
            result = runner.invoke(config_app, ["set", "--global", "default_agent", "cursor"])

        assert result.exit_code == 0
        data = yaml.safe_load((global_home / "config.yml").read_text())
        assert data["default_agent"] == "cursor", f"Second set should overwrite first, got {data['default_agent']}"

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_set_exclude_files_parses_comma_separated_list(self, tmp_path: Path) -> None:
        """`exclude_files` is an accepted list key; comma-separated input persists as a YAML list."""
        result = runner.invoke(
            config_app,
            ["set", "exclude_files", ".claude/agents/lead.md, .claude/skills/**", "--path", str(tmp_path)],
        )
        assert result.exit_code == 0, result.output
        data = yaml.safe_load((tmp_path / ".ails" / "config.yml").read_text())
        assert data["exclude_files"] == [".claude/agents/lead.md", ".claude/skills/**"]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_malformed_global_config_is_reported(self, tmp_path: Path) -> None:
        """Malformed YAML in the global config stops `config list` with an error naming the file."""
        global_home = tmp_path / ".reporails"
        _write_global_config(global_home, "default_agent: [unclosed\n  bad: yaml: :\n")

        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["list", "--global"])

        assert isinstance(result.exception, ConfigUnreadableError)
        assert str(global_home / "config.yml") in str(result.exception)


class TestSettableKeysPerScope:
    """The project file takes every project setting; the global file only those it is read for."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_global_set_refuses_a_project_only_key_and_lists_the_global_keys(self, tmp_path: Path) -> None:
        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=tmp_path / "config.yml",
        ):
            result = runner.invoke(config_app, ["set", "--global", "heal_exclude", "x"])
        assert result.exit_code == 2
        assert "Unknown config key: heal_exclude" in result.output
        assert "exclude_dirs" in result.output
        assert not (tmp_path / "config.yml").exists()

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_project_set_takes_a_project_only_key(self, tmp_path: Path) -> None:
        result = runner.invoke(config_app, ["set", "heal_exclude", "x", "--path", str(tmp_path)])
        assert result.exit_code == 0, result.output
        assert yaml.safe_load((tmp_path / ".ails" / "config.yml").read_text())["heal_exclude"] == ["x"]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_get_says_not_set_for_a_settable_absent_key(self, tmp_path: Path) -> None:
        result = runner.invoke(config_app, ["get", "heal_exclude", "--path", str(tmp_path)])
        assert result.exit_code == 0
        assert "(not set)" in result.output
