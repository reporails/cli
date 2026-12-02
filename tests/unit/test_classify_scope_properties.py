"""A file matched through a config scope carries that scope's `vcs`; a file with none gets it from where it sits."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.classify.generic_type import make_generic_classified
from reporails_cli.core.discovery.agent_config import load_config_file_types, scope_holding_pattern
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
@pytest.mark.parametrize("verb", ["imported", "read"])
def test_link_reached_file_in_the_project_is_committed(tmp_path: Path, verb: str) -> None:
    target = tmp_path / "docs" / "a.md"
    cf = make_generic_classified(target, [_edge(tmp_path / "CLAUDE.md", target, verb)], tmp_path, frozenset())

    assert cf.properties["vcs"] == "committed"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_link_reached_file_in_the_home_folder_is_external(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    project = tmp_path / "project"
    project.mkdir()
    target = tmp_path / "home" / "notes" / "a.md"
    cf = make_generic_classified(target, [_edge(project / "CLAUDE.md", target, "imported")], project, frozenset())

    assert cf.properties["vcs"] == "external"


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


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_scope_holding_a_pattern_tells_the_plugin_scope_from_the_project_scope() -> None:
    spec = load_config_file_types(RunContext().rules().file_type_documents("claude"))["plugins"]

    project = scope_holding_pattern(spec, ".claude-plugin/plugin.json")
    below_root = scope_holding_pattern(spec, "<.claude-plugin/plugin.json>/.claude-plugin/plugin.json")

    assert project is not None and "root_marker" not in project
    assert below_root is not None and below_root["root_marker"] == ".claude-plugin/plugin.json"
    assert scope_holding_pattern(spec, "nowhere/*.json") is None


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


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_link_reached_file_git_ignores_is_gitignored(tmp_path: Path) -> None:
    target = tmp_path / "docs" / "a.md"
    cf = make_generic_classified(
        target, [_edge(tmp_path / "CLAUDE.md", target, "imported")], tmp_path, frozenset({target})
    )

    assert cf.properties["vcs"] == "gitignored"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_file_outside_the_project_stays_external_even_when_listed_as_ignored(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    target = tmp_path / "elsewhere" / "a.md"
    cf = make_generic_classified(
        target, [_edge(project / "CLAUDE.md", target, "imported")], project, frozenset({target})
    )

    assert cf.properties["vcs"] == "external"
