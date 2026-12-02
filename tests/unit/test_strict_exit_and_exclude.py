"""Regression tests for two 0.5.12 fixes lacking a natural home: strict-exit
path-form alignment and the `exclude_files` re-filter on the `@import` link-walk.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest



@dataclass
class _Finding:
    file: str


@dataclass
class _Result:
    findings: tuple[_Finding, ...]


class TestExcludeFilesDropsLinkWalked:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_link_walked_left_out_file_is_not_classified(self, tmp_path: Path) -> None:
        """The @import link walk does not reach a file the run left out."""
        from reporails_cli.core.discovery.exclusions import parse_run_exclusions
        from reporails_cli.core.lint.rule_runner import _classify_agent_files
        from reporails_cli.core.platform.config.run_context import RunContext
        from reporails_cli.core.platform.dto.results import ProjectConfig

        (tmp_path / "CLAUDE.md").write_text("# P\n\n@VENDORED.md\n\n@other.md\n", encoding="utf-8")
        (tmp_path / "VENDORED.md").write_text("Always lint.\n", encoding="utf-8")
        (tmp_path / "other.md").write_text("Always test.\n", encoding="utf-8")
        (tmp_path / ".ails").mkdir()
        (tmp_path / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")
        exclusions = parse_run_exclusions(tmp_path, (), ("VENDORED.md",))

        classified = _classify_agent_files(
            RunContext(),
            tmp_path,
            [tmp_path / "CLAUDE.md"],
            "claude",
            ProjectConfig(generic_scanning=True),
            exclusions=exclusions,
            git_ignored=None,
        )
        names = {cf.path.name for cf in classified}
        assert names == {"CLAUDE.md", "other.md"}
