"""A capability spec under the run's exclusions: listing every instance leaves out excluded folders and
files, while a file or capability the user names is checked whatever is excluded."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify.capability_paths import list_capability_targets
from reporails_cli.core.classify.focus_expansion import resolve_capability_spec
from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli import check_flow
from reporails_cli.interfaces.cli.check_flow import CheckInputs, CheckState
from tests.fake_models import no_models

BACKLOG_GLOB = ".claude/skills/backlog/SKILL.md"


def _config(project: Path, text: str) -> None:
    (project / ".ails").mkdir(exist_ok=True)
    (project / ".ails" / "config.yml").write_text(text, encoding="utf-8")


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "proj"
    (root / ".git").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Project\n\nRun the tests with pytest.\n", encoding="utf-8")
    for name in ("backlog", "other"):
        skill = root / ".claude" / "skills" / name
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(f"---\nname: {name}\ndescription: Does {name}.\n---\n\n# {name}\n", "utf-8")
    return root


def _scope(
    project: Path,
    targets: list[str],
    exclude_dirs: list[str] | None = None,
    exclude_files: list[str] | None = None,
) -> CheckState | None:
    """Run the flow's target and scope phases; the state, or None when the run ended empty."""
    state = CheckState(
        run=RunContext(),
        inputs=CheckInputs(
            targets=targets,
            format_opt="json",
            agent="claude",
            exclude_dirs=exclude_dirs,
            exclude_files=exclude_files,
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
    return state if check_flow._flow_scope(state) else None


def _names(state: CheckState) -> set[str]:
    return {f.parent.name if f.name == "SKILL.md" else f.name for f in state.scope.instruction_files}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_listing_leaves_out_a_flag_file_glob(project: Path) -> None:
    exclusions = load_run_exclusions(RunContext().project_config(project), project, None, [BACKLOG_GLOB])
    listed = list_capability_targets(RunContext(), "claude", "skills", project, exclusions)
    assert [p.parent.name for p in listed] == ["other"]
    spec, _ = resolve_capability_spec(RunContext(), "skills", "", "claude", project_root=project, exclusions=exclusions)
    assert {p.parent.name for p in spec} == {"other"}


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_a_listing_whose_every_file_is_excluded_is_an_empty_run(project: Path) -> None:
    assert _scope(project, ["skills"], exclude_files=[".claude/skills/**/SKILL.md"]) is None
    assert _scope(project, ["skills"], exclude_dirs=["skills"]) is None


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_auto_detect_gives_a_named_config_excluded_skill_to_its_native_owner(project: Path) -> None:
    from reporails_cli.core.discovery.agents import partition_by_native_owner

    _config(project, "exclude_dirs:\n  - backlog\n")
    state = CheckState(
        run=RunContext(),
        inputs=CheckInputs(
            targets=["skills:backlog"],
            format_opt="json",
            agent="",
            exclude_dirs=None,
            exclude_files=None,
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
    assert _names(state) == {"backlog"}
    owners = partition_by_native_owner(state.scope.filtered, project)
    skill = next(f for f in state.scope.instruction_files if f.name == "SKILL.md")
    assert owners[skill.as_posix()] == "claude"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_mcp_and_cli_name_the_same_files_under_the_same_tokens(project: Path) -> None:
    from reporails_cli.interfaces.mcp import validate_targets

    _config(project, "exclude_dirs:\n  - backlog\n")
    root = project.resolve()
    for token, expected in (("skills:backlog", {"backlog"}), ("skills", {"other"})):
        state = _scope(project, [token])
        assert state is not None
        mcp = validate_targets.resolve_validate_targets(RunContext(), (token,), root)
        assert not isinstance(mcp, dict)
        assert {p.parent.name for p in mcp.files} == expected == _names(state)
