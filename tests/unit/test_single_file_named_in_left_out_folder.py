"""A single file validated inside a config-excluded folder is named on both surfaces."""

from __future__ import annotations

from pathlib import Path




def _project(tmp_path: Path) -> tuple[Path, Path]:
    project = tmp_path / "proj"
    (project / ".ails").mkdir(parents=True)
    (project / ".ails" / "config.yml").write_text("exclude_dirs: [skills]\n", encoding="utf-8")
    (project / "CLAUDE.md").write_text("# proj\n\nAlways run the tests.\n", encoding="utf-8")
    skill = project / ".claude" / "skills" / "foo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: foo\ndescription: Does foo.\n---\n\nRun foo.\n", encoding="utf-8")
    return project, skill
