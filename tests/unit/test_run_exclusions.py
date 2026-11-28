"""The run's exclusion set: flag and config union, what it leaves out, what it records, and the link walk."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.classify.link_walker import walk_markdown_links
from reporails_cli.core.discovery.exclusions import (
    covers,
    leaves_out,
    load_run_exclusions,
    no_exclusions,
    parse_run_exclusions,
    record_patterns,
    with_named,
)
from reporails_cli.core.pipeline import check_one
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.discovery import DEFAULT_EXCLUDE_DIRS
from reporails_cli.core.platform.dto.pipeline import Discovered
from reporails_cli.interfaces.cli import check_flow
from reporails_cli.interfaces.cli.check_flow import CheckInputs, CheckState
from tests.fake_models import no_models


def _write_config(project: Path, body: str) -> None:
    (project / ".ails").mkdir(exist_ok=True)
    (project / ".ails" / "config.yml").write_text(body, encoding="utf-8")


def _gs_project(tmp_path: Path, config: str = "") -> Path:
    project = tmp_path / "proj"
    (project / "ext").mkdir(parents=True)
    (project / "docs").mkdir()
    (project / "CLAUDE.md").write_text(
        "# Proj\n\nAlways run the tests.\n\n@ext/notes.md\n\nSee [ref](ext/ref.md) and [b](docs/b.md).\n",
        encoding="utf-8",
    )
    (project / "ext" / "notes.md").write_text("Always use tabs.\n\n[a](a.md)\n", encoding="utf-8")
    (project / "ext" / "ref.md").write_text("Never skip tests.\n", encoding="utf-8")
    (project / "ext" / "a.md").write_text("See [b](../docs/b.md).\n", encoding="utf-8")
    (project / "docs" / "b.md").write_text("Always lint.\n", encoding="utf-8")
    _write_config(project, "generic_scanning: true\n" + config)
    return project


# ─── The owner ──────────────────────────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_flags_join_config_for_folders_and_globs(tmp_path: Path) -> None:
    _write_config(tmp_path, "exclude_dirs: [ext]\nexclude_files: ['a/*.md']\n")
    excl = load_run_exclusions(RunContext().project_config(tmp_path), tmp_path, ["docs"], ["b/*.md"])
    assert {d.text for d in excl.dirs} == {"ext", "docs"}
    assert set(excl.files) == {"a/*.md", "b/*.md"}
    for name in (*DEFAULT_EXCLUDE_DIRS, "ext", "docs"):
        assert excl.prunes(str(tmp_path / name), name, os.path.realpath(tmp_path / name))
    assert not excl.prunes(str(tmp_path / "other"), "other", str(tmp_path / "other"))


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(
    ("rel", "pruned"),
    [
        (".claude/worktrees", True),
        (".claude/plans", True),
        ("pkg/.claude/worktrees", True),
        ("docs/worktrees", False),
        ("plans", False),
        (".claude/rules", False),
    ],
)
def test_agent_working_folders_are_skipped_only_inside_the_agent_folder(tmp_path: Path, rel: str, pruned: bool) -> None:
    excl = no_exclusions(tmp_path)
    folder = tmp_path / rel
    assert excl.prunes(str(folder), folder.name, os.path.realpath(folder)) is pruned
    assert covers(excl, folder / "README.md") is pruned


@pytest.mark.unit
@pytest.mark.subsys_map
def test_leaves_out_tests_user_patterns_only(tmp_path: Path) -> None:
    excl = load_run_exclusions(RunContext().project_config(tmp_path), tmp_path, ["ext"], ["notes/*.md"])
    assert leaves_out(excl, tmp_path / "ext" / "x.md")
    assert leaves_out(excl, tmp_path / "deep" / "ext" / "x.md")
    assert leaves_out(excl, tmp_path / "notes" / "x.md")
    assert not leaves_out(excl, tmp_path / "docs" / "x.md")
    # A built-in default is walked past, never "left out" by the user.
    assert not leaves_out(excl, tmp_path / "vendor" / "x.md")
    assert not leaves_out(no_exclusions(tmp_path), tmp_path / "ext" / "x.md")


@pytest.mark.unit
@pytest.mark.subsys_map
def test_leaves_out_logical_resolved_and_symlinked_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = tmp_path / "real"
    (real / "ext").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    # Root given through the link, path given resolved.
    assert leaves_out(parse_run_exclusions(link, ["ext"], ()), (real / "ext" / "x.md").resolve())
    # Root resolved, path given through the link.
    assert leaves_out(parse_run_exclusions(real.resolve(), ["ext"], ()), link / "ext" / "x.md")
    # Glob form through the link.
    assert leaves_out(parse_run_exclusions(link, (), ("ext/*.md",)), (real / "ext" / "x.md").resolve())
    # Relative logical path against an absolute root's cwd-independent form (cwd on the same drive).
    monkeypatch.chdir(tmp_path)
    assert leaves_out(parse_run_exclusions(real, ["ext"], ()), Path(os.path.relpath(real / "ext" / "x.md")))


@pytest.mark.unit
@pytest.mark.subsys_map
def test_record_sorted_drops_put_back_keeps_unmatched(tmp_path: Path) -> None:
    excl = parse_run_exclusions(tmp_path, ["zeta", "ext", "gone"], ["b/*.md", "a/*.md", "b/*.md"])
    assert record_patterns(excl) == (("ext", "gone", "zeta"), ("a/*.md", "b/*.md"))
    named = with_named(excl, [tmp_path / "ext" / "x.md", tmp_path / "a" / "y.md"])
    assert record_patterns(named) == (("ext", "gone", "zeta"), ("a/*.md", "b/*.md"))
    assert record_patterns(named, narrowed=True) == (("gone", "zeta"), ("b/*.md",))


@pytest.mark.unit
@pytest.mark.subsys_map
def test_leaves_out_exempts_named_paths_and_walks_keep_their_folders(tmp_path: Path) -> None:
    excl = parse_run_exclusions(tmp_path, ["ext", "other"], ["a/*.md"])
    named = with_named(excl, [tmp_path / "ext" / "x.md", tmp_path / "a" / "y.md"])
    assert leaves_out(excl, tmp_path / "ext" / "x.md")
    assert not leaves_out(named, tmp_path / "ext" / "x.md")
    assert not leaves_out(named, tmp_path / "a" / "y.md")
    assert leaves_out(named, tmp_path / "ext" / "z.md")
    assert leaves_out(named, tmp_path / "other" / "z.md")
    assert excl.prunes(str(tmp_path / "ext"), "ext", str(tmp_path / "ext")) and excl.prunes(
        str(tmp_path / "other"), "other", str(tmp_path / "other")
    )
    assert not named.prunes(str(tmp_path / "ext"), "ext", str(tmp_path / "ext")) and named.prunes(
        str(tmp_path / "other"), "other", str(tmp_path / "other")
    )


# ─── The link walk ──────────────────────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize(
    "excl",
    [
        lambda root: parse_run_exclusions(root, ["ext"], ()),
        lambda root: parse_run_exclusions(root, (), ("ext/*.md",)),
    ],
    ids=["folder", "glob"],
)
def test_walker_never_enters_a_left_out_target(tmp_path: Path, excl) -> None:
    project = _gs_project(tmp_path)
    file_types = load_file_types(
        RunContext().rules().file_type_documents("claude"), "claude", config=RunContext().project_config(project)
    )
    classified = classify_files(
        project, [project / "CLAUDE.md"], file_types, RunContext(), generic_scanning=True, exclusions=excl(project)
    )
    reached = {cf.path.resolve() for cf in classified}
    assert (project / "docs" / "b.md").resolve() in reached
    assert not any("ext" in p.relative_to(project.resolve()).parts for p in reached)
    # ext/a.md -> docs/b.md is reachable only through a left-out file.
    only = walk_markdown_links(
        {project / "CLAUDE.md": "main"}, project, {project / "CLAUDE.md"}, exclusions=excl(project)
    )
    assert {e.source.name for e in only} == {"CLAUDE.md"}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_walker_never_skips_a_seed(tmp_path: Path) -> None:
    project = _gs_project(tmp_path)
    seed = project / "ext" / "notes.md"
    edges = walk_markdown_links({seed: "main"}, project, {seed}, exclusions=parse_run_exclusions(project, ["ext"], ()))
    assert edges == []  # the seed itself is walked; its only link (a.md) is left out
    other = project / "CLAUDE.md"
    edges = walk_markdown_links(
        {other: "main", seed: "main"}, project, {other, seed}, exclusions=no_exclusions(project)
    )
    assert edges


# ─── The scope fold, CLI and MCP ────────────────────────────────────────

_CASES = [
    ("flag-folder", "", ["ext"], None),
    ("config-folder", "exclude_dirs: [ext]\n", None, None),
    ("flag-glob", "", None, ["ext/*.md"]),
    ("config-glob", "exclude_files: ['ext/*.md']\n", None, None),
]


def _fold_names(files) -> set[str]:
    return {Path(f).name for f in files}


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(("case", "config", "flag_dirs", "flag_files"), _CASES, ids=[c[0] for c in _CASES])
def test_cli_scope_fold_never_checks_a_left_out_file(tmp_path, case, config, flag_dirs, flag_files) -> None:
    project = _gs_project(tmp_path, config)
    inputs = CheckInputs(
        targets=[],
        format_opt="json",
        agent="claude",
        exclude_dirs=flag_dirs,
        exclude_files=flag_files,
        ascii_mode=True,
        strict=False,
        verbose=False,
        heal=False,
        dry_run=False,
        cwd=False,
        project_root=project,
    )
    state = CheckState(run=RunContext(), inputs=inputs, models=no_models())
    state.targets.target = project
    check_flow._resolve_scope_at_target(state)
    check_flow._apply_generic_scan(state)
    names = _fold_names(state.scope.instruction_files)
    assert "CLAUDE.md" in names
    assert not names & {"notes.md", "ref.md", "a.md"}
    assert "docs/b.md" in state.scope.file_type_by_path
    assert not any("ext" in k.split("/") for k in state.scope.file_type_by_path)


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(("case", "config"), [(c[0], c[1]) for c in _CASES if c[1]], ids=[c[0] for c in _CASES if c[1]])
def test_mcp_discover_files_fold_never_checks_a_left_out_file(tmp_path, case, config) -> None:
    project = _gs_project(tmp_path, config)
    discovered = check_one.discover_files(RunContext(), project)
    assert isinstance(discovered, Discovered)
    names = _fold_names(discovered.instruction_files)
    assert "CLAUDE.md" in names
    assert not names & {"notes.md", "ref.md", "a.md"}
    assert "docs/b.md" in discovered.file_type_by_path
    assert not any("ext" in k.split("/") for k in discovered.file_type_by_path)
    exclusions = discovered.left_out.exclusions
    assert exclusions is not None
    assert exclusions.dirs or exclusions.files


# ─── The Excluded record on a narrowed run ──────────────────────────────


def _scope_state(project: Path, path_targets: set[Path], specs: list[tuple[str, str]]) -> CheckState:
    inputs = CheckInputs(
        targets=[],
        format_opt="json",
        agent="claude",
        exclude_dirs=["ext"],
        exclude_files=None,
        ascii_mode=True,
        strict=False,
        verbose=False,
        heal=False,
        dry_run=False,
        cwd=False,
        project_root=project,
    )
    state = CheckState(run=RunContext(), inputs=inputs, models=no_models())
    state.targets.target = project
    state.targets.path_targets = path_targets
    state.targets.capability_specs = specs
    return state


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(
    ("case", "kept"),
    [
        ("file", False),
        ("file+folder", True),
        ("file+listing", True),
        ("named-capability", False),
        ("named-capability+listing", True),
    ],
)
def test_excluded_record_drops_a_named_files_pattern_only_when_the_run_is_only_named_files(
    tmp_path: Path, case: str, kept: bool
) -> None:
    project = _gs_project(tmp_path)
    named = project / "ext" / "notes.md"
    targets, specs, cap_paths = {named}, [], frozenset()
    if case == "file+folder":
        targets = {named, project / "docs"}
    elif case == "file+listing":
        specs = [("hooks", "")]
    elif case.startswith("named-capability"):
        targets, specs, cap_paths = set(), [("skills", "backlog")], frozenset({named})
        if case.endswith("listing"):
            specs.append(("hooks", ""))
    state = _scope_state(project, targets, specs)
    check_flow._resolve_scope_at_target(state, cap_paths)
    assert (state.render.excluded[0] == ("ext",)) is kept


@pytest.mark.unit
@pytest.mark.subsys_map
def test_covers_a_named_folder_hit_spares_a_folder_holding_a_named_file(tmp_path: Path) -> None:
    named_file = tmp_path / "pkg" / "docs" / "a.md"
    named_file.parent.mkdir(parents=True)
    named_file.write_text("x")
    (named_file.parent / "b.md").write_text("x")
    excl = with_named(parse_run_exclusions(tmp_path, ["docs"], ()), [named_file])
    assert not covers(excl, named_file)
    assert not covers(excl, tmp_path / "pkg" / "docs")
    assert not covers(excl, tmp_path / "pkg" / "docs" / "b.md")
    assert covers(excl, tmp_path / "docs" / "b.md")
    assert not covers(excl, tmp_path / "pkg" / "other.md")
    assert not covers(excl, tmp_path.parent / "docs" / "b.md")


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_a_file_named_like_a_default_folder_is_not_covered_but_its_contents_are(tmp_path: Path) -> None:
    (tmp_path / "build").write_text("x")
    (tmp_path / "dist").mkdir()
    excl = no_exclusions(tmp_path)
    assert not covers(excl, tmp_path / "build")
    assert covers(excl, tmp_path / "dist" / "a.md")
