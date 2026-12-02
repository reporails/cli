"""A single file validated inside a config-excluded folder is named on both surfaces."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import leaves_out
from reporails_cli.core.pipeline.mapping import discover_scope
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import NamedPaths


def _project(tmp_path: Path) -> tuple[Path, Path]:
    project = tmp_path / "proj"
    (project / ".ails").mkdir(parents=True)
    (project / ".ails" / "config.yml").write_text("exclude_dirs: [skills]\n", encoding="utf-8")
    (project / "CLAUDE.md").write_text("# proj\n\nAlways run the tests.\n", encoding="utf-8")
    skill = project / ".claude" / "skills" / "foo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: foo\ndescription: Does foo.\n---\n\nRun foo.\n", encoding="utf-8")
    return project, skill


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_single_file_pass_names_the_file_and_lists_nothing(tmp_path: Path) -> None:
    project, skill = _project(tmp_path)
    found = discover_scope(
        RunContext(), project, "claude", None, None, scan_files=False, named=NamedPaths(frozenset({skill}))
    )
    assert found.exclusions is not None
    assert skill in found.exclusions.named
    assert not leaves_out(found.exclusions, skill)
    assert found.files == []
    assert found.excluded == ((), ())
