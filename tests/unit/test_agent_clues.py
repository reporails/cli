"""An agent is detected only from a clue that points at that agent and no other."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.agents import (
    detect_agents,
    resolve_agent,
)
from reporails_cli.core.platform.config.run_context import RunContext


def _write(root: Path, rel: str, text: str = "# Notes\n\nRun `make test` before committing.\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _detected(root: Path) -> list[str]:
    return sorted(a.agent_type.id for a in detect_agents(RunContext(), root))


_SKILL = "---\nname: foo\ndescription: Use when foo is needed\n---\n\n# Foo\n\nDo `foo`.\n"


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_folder_with_only_agents_md_is_generic(tmp_path: Path) -> None:
    _write(tmp_path, "AGENTS.md")

    assert _detected(tmp_path) == ["generic"]
    assert resolve_agent("", detect_agents(RunContext(), tmp_path), tmp_path) == ("", False, False)


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_editor_settings_do_not_make_a_project_copilot(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor/rules/style.mdc", "---\nalwaysApply: true\n---\n\n- Use `ruff`.\n")
    _write(tmp_path, "AGENTS.md")
    _write(tmp_path, ".vscode/settings.json", '{"editor.fontSize": 14}\n')

    assert _detected(tmp_path) == ["cursor", "generic"]
