"""Unit tests for ails config set/get/list with --global flag."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.config_command import config_app

runner = CliRunner()


def _write_global_config(global_home: Path, content: str) -> Path:
    config_path = global_home / "config.yml"
    global_home.mkdir(parents=True, exist_ok=True)
    config_path.write_text(content, encoding="utf-8")
    return config_path


class TestGlobalGet:
    """Test config get --global."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_reads_from_home_config(self, tmp_path: Path) -> None:
        global_home = tmp_path / ".reporails"
        _write_global_config(global_home, "default_agent: cursor\n")
        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["get", "--global", "default_agent"])
        assert result.exit_code == 0
        assert "cursor" in result.output


class TestGlobalList:
    """Test config list --global."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_shows_global_only(self, tmp_path: Path) -> None:
        global_home = tmp_path / ".reporails"
        _write_global_config(global_home, "default_agent: claude\ntier: pro\n")
        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["list", "--global"])
        assert result.exit_code == 0
        assert "default_agent: claude" in result.output
        assert "tier: pro" in result.output


class TestListMerge:
    """Test config list shows global fallbacks annotated."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_shows_global_fallback_annotated(self, tmp_path: Path) -> None:
        # Project has exclude_dirs but no default_agent
        project = tmp_path / "project"
        cfg_dir = project / ".ails"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "config.yml").write_text("exclude_dirs:\n  - vendor\n")

        global_home = tmp_path / ".reporails"
        _write_global_config(global_home, "default_agent: claude\n")

        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["list", "--path", str(project)])
        assert result.exit_code == 0
        assert "default_agent: claude (global)" in result.output
        assert "exclude_dirs:" in result.output

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_project_value_not_annotated(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        cfg_dir = project / ".ails"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "config.yml").write_text("default_agent: cursor\n")

        global_home = tmp_path / ".reporails"
        _write_global_config(global_home, "default_agent: claude\n")

        with patch(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            return_value=global_home / "config.yml",
        ):
            result = runner.invoke(config_app, ["list", "--path", str(project)])
        assert result.exit_code == 0
        assert "default_agent: cursor" in result.output
        assert "(global)" not in result.output


class TestConfigEdgeCases:
    """Edge cases for config commands."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_heal_exclude_is_read_from_the_project_and_local_files_only(self, tmp_path: Path) -> None:
        """`heal_exclude` set from the command line persists, and the loader combines the
        project file with the local file."""
        from reporails_cli.core.platform.config.config import get_project_config

        result = runner.invoke(config_app, ["set", "heal_exclude", "archive/**", "--path", str(tmp_path)])
        assert result.exit_code == 0, result.output
        (tmp_path / ".ails" / "config.local.yml").write_text("heal_exclude: [drafts/**]\n", encoding="utf-8")

        assert get_project_config(tmp_path).heal_exclude == ["archive/**", "drafts/**"]


class TestSettableKeysPerScope:
    """The project file takes every project setting; the global file only those it is read for."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_get_prints_a_key_the_file_holds_and_refuses_an_unsettable_absent_one(self, tmp_path: Path) -> None:
        (tmp_path / ".ails").mkdir()
        (tmp_path / ".ails" / "config.yml").write_text("segmentation: legacy\n", encoding="utf-8")
        held = runner.invoke(config_app, ["get", "segmentation", "--path", str(tmp_path)])
        assert held.exit_code == 0
        assert "segmentation: legacy" in held.output

        absent = runner.invoke(config_app, ["get", "mapper", "--path", str(tmp_path)])
        assert absent.exit_code == 2
        assert "Unknown config key: mapper" in absent.output
