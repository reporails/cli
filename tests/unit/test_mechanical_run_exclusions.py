"""Mechanical checks resolve their targets under the run's exclusion set."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import no_exclusions, parse_run_exclusions
from reporails_cli.core.lint.mechanical.checks_absent import file_absent
from reporails_cli.core.platform.config.run_context import RunContext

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


def test_file_absent_ignores_a_forbidden_file_in_a_left_out_folder(tmp_path: Path) -> None:
    (tmp_path / "vendored").mkdir()
    (tmp_path / "vendored" / "BAD.md").write_text("x\n", encoding="utf-8")
    left_out = parse_run_exclusions(tmp_path, ["vendored"], ())
    args = {"pattern": "**/BAD.md", "_exclusions": left_out}
    assert file_absent(RunContext(), tmp_path, args, []).passed
    kept = no_exclusions(tmp_path)
    assert not file_absent(RunContext(), tmp_path, {"pattern": "**/BAD.md", "_exclusions": kept}, []).passed
