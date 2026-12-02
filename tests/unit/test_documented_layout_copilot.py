"""Copilot file types match the locations GitHub's and VS Code's docs name."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.discovery.agents import detect_agents
from reporails_cli.core.platform.config.run_context import RunContext


@pytest.fixture
def home(monkeypatch, tmp_path) -> Path:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", str(home_dir))  # Path.home() reads USERPROFILE on Windows
    return home_dir


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# x\n", encoding="utf-8")
    return path


def _type_of(project: Path, path: Path) -> str:
    classified = classify_files(
        project, [path], load_file_types(RunContext().rules().file_type_documents("copilot"), "copilot"), RunContext()
    )
    return classified[0].file_type


def _ids(root: Path) -> list[str]:
    return sorted(a.agent_type.id for a in detect_agents(RunContext(), root))
