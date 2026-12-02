"""Discovery filters each agent's files once with the run's exclusions: a named file stays, a left-out path
(also through a symlink) goes, and the Excluded record is the exclusion set's own."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.pipeline.mapping import agent_file_pairs
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli import check_flow
from reporails_cli.interfaces.cli.check_flow import CheckInputs, CheckState
from tests.fake_models import no_models

RULE = "---\npaths:\n  - 'src/**'\n---\n\n# A\n\nUse type hints on every function.\n"
SKILL = "---\nname: foo\ndescription: Does foo.\n---\n\nRun foo.\n"


@pytest.fixture(autouse=True)
def _fresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()


def _project(tmp_path: Path, config: str | None = None) -> Path:
    root = tmp_path / "proj"
    (root / ".git").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Project\n\nRun the tests with pytest.\n", encoding="utf-8")
    rule = root / ".claude" / "rules" / "a.md"
    rule.parent.mkdir(parents=True)
    rule.write_text(RULE, encoding="utf-8")
    (root / ".claude" / "settings.json").write_text('{"permissions": {"allow": []}}\n', encoding="utf-8")
    if config is not None:
        (root / ".ails").mkdir()
        (root / ".ails" / "config.yml").write_text(config, encoding="utf-8")
    return root


def _state(
    project: Path, targets: list[str], dirs: list[str] | None = None, files: list[str] | None = None
) -> CheckState:
    state = CheckState(
        run=RunContext(),
        inputs=CheckInputs(
            targets=targets,
            format_opt="json",
            agent="",
            exclude_dirs=dirs,
            exclude_files=files,
            ascii_mode=True,
            strict=False,
            verbose=False,
            heal=False,
            dry_run=False,
            cwd=False,
            project_root=project,
        ),
        models=no_models(),
    )
    check_flow._flow_targets(state)
    assert check_flow._flow_scope(state)
    return state


def _rule_files(filtered: list) -> set[Path]:
    return {safe_resolve(f) for a in filtered if a.agent_type.id == "claude" for f in a.rule_files}


def _owner_of(filtered: list, project: Path, rule: Path) -> str:
    pairs = agent_file_pairs([rule], filtered, project, explicit=False, effective_agent="claude")
    return next(owner for owner, files in pairs if rule in files)


def _symlinked(tmp_path: Path) -> tuple[Path, Path]:
    project = _project(tmp_path)
    real = project / ".agents" / "skills" / "foo"
    real.mkdir(parents=True)
    (real / "SKILL.md").write_text(SKILL, encoding="utf-8")
    (project / ".claude" / "skills").symlink_to(Path("..") / ".agents" / "skills")
    return project, project / ".claude" / "skills" / "foo" / "SKILL.md"


def _listed(found) -> set[Path]:
    return {safe_resolve(f) for f in found.files} | {
        safe_resolve(f) for a in found.filtered for f in (*a.instruction_files, *a.rule_files, *a.config_files)
    }
