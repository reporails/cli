"""A file discovery finds outside the scan root still classifies.

Discovery already expands `~` when it globs a home-rooted file_type pattern
(`agent_discovery._glob_external`, `_glob_directory_entries`) — the auto-memory
notes under `~/.claude/projects/<id>/memory/`, the user-scope `~/.claude/CLAUDE.md`,
and another agent's home file all land in the file list the classifier receives.
Classification matched the raw `~` pattern against the file's absolute path
without expanding it, so every one of these discovered files fell through
every `file_type` and reached the wire untyped (`generic`). These tests
demonstrate the classifier now types them; a project-rooted file's
classification is unchanged.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.utils.utils import config_pattern_matches


@pytest.fixture
def home(monkeypatch, tmp_path) -> Path:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", str(home_dir))  # Path.home() reads USERPROFILE on Windows
    return home_dir


class TestConfigPatternMatchesExpandsHome:
    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_home_rooted_leaf_pattern_matches_the_absolute_path_it_found(self, home: Path) -> None:
        """`~/.claude/CLAUDE.md` matches the absolute path discovery expanded to find it."""
        rel_path = (home / ".claude" / "CLAUDE.md").as_posix()
        assert config_pattern_matches(
            rel_path, "~/.claude/CLAUDE.md", home=RunContext().home().user_home, expand_user=RunContext().expand_user
        )

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_home_rooted_directory_glob_matches_an_entry_file_inside_it(self, home: Path) -> None:
        """A trailing-slash home pattern (`~/.claude/projects/*/memory/`) matches a note inside."""
        rel_path = (home / ".claude" / "projects" / "proj-slug" / "memory" / "notes.md").as_posix()
        assert config_pattern_matches(
            rel_path,
            "~/.claude/projects/*/memory/",
            home=RunContext().home().user_home,
            expand_user=RunContext().expand_user,
        )

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_project_relative_path_is_unaffected_by_a_home_pattern_in_the_same_list(self) -> None:
        """A project file still matches its own project pattern first, home pattern present or not."""
        assert config_pattern_matches(
            "CLAUDE.md", "**/CLAUDE.md", home=RunContext().home().user_home, expand_user=RunContext().expand_user
        )
        assert not config_pattern_matches(
            "CLAUDE.md", "~/.claude/CLAUDE.md", home=RunContext().home().user_home, expand_user=RunContext().expand_user
        )
