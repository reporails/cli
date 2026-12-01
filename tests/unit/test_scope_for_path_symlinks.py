"""A folder check keeps an instruction file that is a symlink into another folder."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.pipeline import check_one
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import Scope

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]


def _no_fetch(url: str, *, headers: object, timeout: float, follow_redirects: bool) -> object:
    raise AssertionError(f"the model host must not be reached: {url}")


def test_scope_for_a_folder_keeps_a_symlinked_instruction_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "proj"
    agents = project / ".claude" / "agents"
    agents.mkdir(parents=True)
    outside = tmp_path / "shared" / "reviewer.md"
    outside.parent.mkdir()
    outside.write_text(
        "---\nname: reviewer\ndescription: Reviews a change.\n---\n\nReview the diff.\n", encoding="utf-8"
    )
    (agents / "reviewer.md").symlink_to(outside)
    (agents / "own.md").write_text("---\nname: own\ndescription: Own agent.\n---\n\nDo it.\n", encoding="utf-8")
    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: True)
    monkeypatch.setattr(check_one, "model_refusal", lambda _run, _fetch: None)

    scope = check_one.scope_for_path(str(agents), project, run=RunContext(), fetch=_no_fetch)

    assert isinstance(scope, Scope)
    assert {f.name for f in scope.instruction_files} == {"reviewer.md", "own.md"}


def test_scope_for_a_linked_file_named_in_the_project_stays_in_that_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "proj"
    rules = project / ".claude" / "rules"
    rules.mkdir(parents=True)
    outside = tmp_path / "shared" / "style.md"
    outside.parent.mkdir()
    outside.write_text("---\npaths: ['src/**']\n---\n\n# Style\n\nUse tabs.\n", encoding="utf-8")
    (rules / "style.md").symlink_to(outside)
    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: True)
    monkeypatch.setattr(check_one, "model_refusal", lambda _run, _fetch: None)

    scope = check_one.scope_for_path(str(rules / "style.md"), project, run=RunContext(), fetch=_no_fetch)

    assert isinstance(scope, Scope)
    assert scope.scan_root == project
    assert scope.single_file == rules / "style.md"


def _ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: True)
    monkeypatch.setattr(check_one, "model_refusal", lambda _run, _fetch: None)


def test_a_run_is_targeted_when_it_is_narrowed_to_a_folder_as_ails_check_judges_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`validate(path=<project>/.github)` and `ails check .github` skip the project-aggregate checks alike."""
    project = tmp_path / "proj"
    (project / ".github").mkdir(parents=True)
    (project / ".github" / "copilot-instructions.md").write_text("# Copilot\n\nRun the tests.\n", encoding="utf-8")
    (project / "CLAUDE.md").write_text("# Project\n\nRun the tests.\n", encoding="utf-8")
    _ready(monkeypatch)

    folder = check_one.scope_for_path(str(project / ".github"), project, run=RunContext(), fetch=_no_fetch)
    whole = check_one.scope_for_path(str(project), project, run=RunContext(), fetch=_no_fetch)

    assert isinstance(folder, Scope) and isinstance(whole, Scope)
    assert folder.targeted
    assert not whole.targeted


def test_one_predicate_decides_whether_a_run_is_targeted() -> None:
    """A re-rooted run, a named file or folder and a single file are targeted; the whole project is not."""
    root, other = Path("/p"), Path("/q")
    assert not check_one.is_targeted_run(root, root, single_file=None, narrowed=False)
    assert check_one.is_targeted_run(other, root, single_file=None, narrowed=False)
    assert check_one.is_targeted_run(root, root, single_file=root / "a.md", narrowed=False)
    assert check_one.is_targeted_run(root, root, single_file=None, narrowed=True)


def test_scope_with_named_paths_covers_only_those_files_as_ails_check_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Naming a file narrows the run to it: the project's other files are neither mapped nor scored."""
    from reporails_cli.core.platform.dto.pipeline import NamedPaths

    project = tmp_path / "proj"
    (project / "prompts").mkdir(parents=True)
    review = (project / "prompts" / "review.md").resolve()
    review.write_text("# Review\n\nAlways run the linter.\n", encoding="utf-8")
    (project / "CLAUDE.md").write_text("# Project\n\nRun the tests.\n", encoding="utf-8")
    _ready(monkeypatch)

    scope = check_one.scope_for_path(
        str(project),
        project,
        NamedPaths(frozenset({review}), narrow=frozenset({review})),
        run=RunContext(),
        fetch=_no_fetch,
    )

    assert isinstance(scope, Scope)
    assert [f.name for f in scope.instruction_files] == ["review.md"]
    assert scope.targeted


def test_a_named_user_level_settings_file_resolves_the_agent_that_loads_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`~/.claude/settings.json` with no `CLAUDE.md` beside it is Claude's file: it is checked, not dropped."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    settings = home / ".claude" / "settings.json"
    settings.write_text('{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]}}', encoding="utf-8")
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    _ready(monkeypatch)

    scope = check_one.scope_for_path(str(settings), project, run=RunContext(), fetch=_no_fetch)

    assert isinstance(scope, Scope), scope
    assert scope.effective_agent == "claude"
    assert [f.name for f in scope.instruction_files] == ["settings.json"]
