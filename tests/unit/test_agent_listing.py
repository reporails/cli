"""`single_file_set` covers a named file under the spelling the run's agents list it under."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from reporails_cli.core.discovery.agents import get_known_agents
from reporails_cli.core.pipeline.agent_listing import listed_spelling, single_file_set
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.discovery import DetectedAgent


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
def test_a_home_link_to_an_outside_file_keeps_its_user_level_spelling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`~/.claude/rules/style.md -> dotfiles/style.md`: the agent lists only the real file, outside the
    user-level root, and the run on the home link covers the link itself."""
    dotfiles = tmp_path / "dotfiles"
    dotfiles.mkdir()
    (dotfiles / "style.md").write_text("---\npaths:\n  - 'src/**'\n---\n\n# Rules\n\n- Always run tests.\n")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    home_rules = tmp_path / "home" / ".claude" / "rules"
    home_rules.mkdir(parents=True)
    link = home_rules / "style.md"
    link.symlink_to(dotfiles / "style.md")
    root = tmp_path / "home" / ".claude"

    run = RunContext()
    agents = [DetectedAgent(get_known_agents(run)["generic"], [dotfiles / "style.md"], [], [])]

    covered = single_file_set(run, link, listed_spelling(run, link, root), agents, root)

    assert covered == [link]
