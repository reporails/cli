"""Unit tests for ails config set/get/list with --global flag."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner


runner = CliRunner()


def _write_global_config(global_home: Path, content: str) -> Path:
    config_path = global_home / "config.yml"
    global_home.mkdir(parents=True, exist_ok=True)
    config_path.write_text(content, encoding="utf-8")
    return config_path
