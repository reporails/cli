"""A file matched through a config scope carries that scope's `vcs`; a file with none gets it from where it sits."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.classify import LinkEdge
from reporails_cli.core.platform.dto.results import ProjectConfig


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_scope_vcs_reaches_classified_files(tmp_path: Path) -> None:
    claude_md = tmp_path / "CLAUDE.md"
    settings = tmp_path / ".claude" / "settings.json"
    local = tmp_path / ".claude" / "settings.local.json"
    settings.parent.mkdir()
    claude_md.write_text("# Project\n\nUse tabs.\n")
    settings.write_text("{}\n")
    local.write_text("{}\n")

    classified = classify_files(
        tmp_path,
        [claude_md, settings, local],
        load_file_types(RunContext().rules().file_type_documents("claude"), "claude"),
        RunContext(),
    )

    vcs = {cf.path.name: cf.properties.get("vcs") for cf in classified}
    assert vcs == {"CLAUDE.md": "committed", "settings.json": "committed", "settings.local.json": "gitignored"}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_scope_in_a_subfolder_leaves_the_other_properties_alone(tmp_path: Path) -> None:
    rule = tmp_path / "sub" / ".claude" / "rules" / "r.md"
    rule.parent.mkdir(parents=True)
    rule.write_text("# Rule\n\nUse tabs.\n")

    (cf,) = classify_files(
        tmp_path, [rule], load_file_types(RunContext().rules().file_type_documents("claude"), "claude"), RunContext()
    )

    assert cf.file_type == "rules"
    assert cf.properties.get("scope") == "path_scoped"
    assert cf.properties.get("vcs") == "committed"


def _edge(source: Path, target: Path, verb: str) -> LinkEdge:
    return LinkEdge(target=target, source=source, source_type="main", depth=1, verb=verb)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_project_added_pattern_file_is_committed(tmp_path: Path) -> None:
    extra = tmp_path / "docs" / "team.md"
    extra.parent.mkdir()
    extra.write_text("# Team\n\nUse tabs.\n")
    config = ProjectConfig(surfaces={"claude.main": {"include": ["docs/team.md"]}})

    classified = classify_files(
        tmp_path,
        [extra],
        load_file_types(RunContext().rules().file_type_documents("claude"), "claude", config=config),
        RunContext(),
    )

    assert [(cf.file_type, cf.properties.get("vcs")) for cf in classified] == [("main", "committed")]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_codex_fallback_filename_is_committed(tmp_path: Path) -> None:
    fallback = tmp_path / "TEAM.md"
    fallback.write_text("# Team\n\nUse tabs.\n")
    config = ProjectConfig(agents={"codex": {"fallback_filenames": ["TEAM.md"]}})

    classified = classify_files(
        tmp_path,
        [fallback],
        load_file_types(RunContext().rules().file_type_documents("codex"), "codex", config=config),
        RunContext(),
    )

    assert [(cf.file_type, cf.properties.get("vcs")) for cf in classified] == [("main", "committed")]


class _Ignores:
    """A `GitIgnored` that lists the files it is built with."""

    def __init__(self, *ignored: Path) -> None:
        self._ignored = frozenset(ignored)

    def __call__(self, root: Path, paths: Sequence[Path]) -> frozenset[Path]:
        return self._ignored & set(paths)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_project_added_pattern_file_git_ignores_is_gitignored(tmp_path: Path) -> None:
    extra = tmp_path / "docs" / "team.md"
    kept = tmp_path / "docs" / "kept.md"
    extra.parent.mkdir()
    extra.write_text("# Team\n\nUse tabs.\n")
    kept.write_text("# Kept\n\nUse tabs.\n")
    config = ProjectConfig(surfaces={"claude.main": {"include": ["docs/*.md"]}})

    classified = classify_files(
        tmp_path,
        [extra, kept],
        load_file_types(RunContext().rules().file_type_documents("claude"), "claude", config=config),
        RunContext(),
        git_ignored=_Ignores(extra),
    )

    assert {cf.path.name: cf.properties.get("vcs") for cf in classified} == {
        "team.md": "gitignored",
        "kept.md": "committed",
    }


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_scope_declared_committed_becomes_gitignored_when_git_ignores_the_file(tmp_path: Path) -> None:
    claude_md = tmp_path / "CLAUDE.md"
    claude_md.write_text("# Project\n\nUse tabs.\n")

    (cf,) = classify_files(
        tmp_path,
        [claude_md],
        load_file_types(RunContext().rules().file_type_documents("claude"), "claude"),
        RunContext(),
        git_ignored=_Ignores(claude_md),
    )

    assert cf.properties.get("vcs") == "gitignored"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_scope_declared_external_stays_external_even_when_listed_as_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    user_md = home / ".claude" / "CLAUDE.md"
    user_md.parent.mkdir(parents=True)
    user_md.write_text("# User\n\nUse tabs.\n")
    project = tmp_path / "project"
    project.mkdir()

    (cf,) = classify_files(
        project,
        [user_md],
        load_file_types(RunContext().rules().file_type_documents("claude"), "claude"),
        RunContext(),
        git_ignored=_Ignores(user_md),
    )

    assert cf.properties.get("vcs") == "external"
