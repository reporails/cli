"""Mechanical checks resolve their targets under the run's exclusion set."""

from __future__ import annotations

from pathlib import Path

import pytest


pytestmark = [pytest.mark.unit, pytest.mark.subsys_lint]


def _project(tmp_path: Path, config: str = "") -> tuple[Path, Path]:
    project = tmp_path / "proj"
    (project / ".ails").mkdir(parents=True)
    if config:
        (project / ".ails" / "config.yml").write_text(config, encoding="utf-8")
    (project / "CLAUDE.md").write_text("# proj\n\nAlways run the tests.\n", encoding="utf-8")
    skill = project / ".claude" / "skills" / "foo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: foo\ndescription: Does foo.\n---\n\nRun foo.\n", encoding="utf-8")
    return project, skill
