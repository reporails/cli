"""Unit tests for capability_paths — per-capability targeting plumbing."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify.capability_paths import (
    available_capabilities,
    canonicalize_capability,
    is_capability_keyword,
    list_capability_targets,
    resolve_capability,
)
from reporails_cli.core.discovery.exclusions import load_run_exclusions, parse_run_exclusions
from reporails_cli.core.platform.config.run_context import RunContext


def _make_skill(root: Path, name: str) -> Path:
    skill_dir = root / ".claude" / "skills" / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_text(f"# {name}\n\nA skill.\n", encoding="utf-8")
    return skill_file


def _make_rule(root: Path, name: str) -> Path:
    rules_dir = root / ".claude" / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_file = rules_dir / f"{name}.md"
    rule_file.write_text(f"# {name}\n\nA rule.\n", encoding="utf-8")
    return rule_file


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_available_capabilities_for_claude_contains_expected_keys() -> None:
    caps = available_capabilities(RunContext().rules().file_type_documents("claude"), "claude", None)
    assert "main" in caps
    assert "skills" in caps
    assert "rules" in caps
    assert "agents" in caps


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_canonicalize_singular_to_plural() -> None:
    assert canonicalize_capability(RunContext(), "skill", "claude", None) == "skills"
    assert canonicalize_capability(RunContext(), "rule", "claude", None) == "rules"
    assert canonicalize_capability(RunContext(), "agent", "claude", None) == "agents"
    assert canonicalize_capability(RunContext(), "skills", "claude", None) == "skills"  # already canonical


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_canonicalize_unknown_capability_returns_none() -> None:
    assert canonicalize_capability(RunContext(), "nonsense", "claude", None) is None


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_canonicalize_unknown_agent_returns_none() -> None:
    assert canonicalize_capability(RunContext(), "skill", "nonexistent-agent", None) is None


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_is_capability_keyword_rejects_paths() -> None:
    assert not is_capability_keyword(RunContext(), ".", "claude", None)
    assert not is_capability_keyword(RunContext(), "./src/", "claude", None)
    assert not is_capability_keyword(RunContext(), "src/foo.md", "claude", None)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_is_capability_keyword_accepts_known_capability() -> None:
    assert is_capability_keyword(RunContext(), "skill", "claude", None)
    assert is_capability_keyword(RunContext(), "skills", "claude", None)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_list_capability_targets_globs_skills(tmp_path: Path) -> None:
    _make_skill(tmp_path, "alpha")
    _make_skill(tmp_path, "beta")
    targets = list_capability_targets(
        RunContext(), "claude", "skills", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
    )
    names = sorted(p.parent.name for p in targets)
    assert names == ["alpha", "beta"]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_list_capability_targets_globs_rules(tmp_path: Path) -> None:
    _make_rule(tmp_path, "git")
    _make_rule(tmp_path, "testing")
    targets = list_capability_targets(
        RunContext(), "claude", "rules", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
    )
    stems = sorted(p.stem for p in targets)
    assert stems == ["git", "testing"]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_resolve_capability_skill_by_parent_dir_name(tmp_path: Path) -> None:
    expected = _make_skill(tmp_path, "alpha")
    resolved = resolve_capability(RunContext(), "claude", "skills", "alpha", tmp_path)
    assert resolved is not None
    assert resolved.parent.name == expected.parent.name


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_resolve_capability_rule_by_stem(tmp_path: Path) -> None:
    expected = _make_rule(tmp_path, "git")
    resolved = resolve_capability(RunContext(), "claude", "rules", "git", tmp_path)
    assert resolved is not None
    assert resolved.stem == expected.stem


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_resolve_capability_missing_returns_none(tmp_path: Path) -> None:
    _make_skill(tmp_path, "alpha")
    assert resolve_capability(RunContext(), "claude", "skills", "nonexistent", tmp_path) is None


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_list_capability_targets_unknown_capability_returns_empty(tmp_path: Path) -> None:
    assert (
        list_capability_targets(
            RunContext(),
            "claude",
            "no-such-cap",
            tmp_path,
            load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
        )
        == []
    )


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_canonicalize_handles_empty_string() -> None:
    assert canonicalize_capability(RunContext(), "", "claude", None) is None


# ── Virtual capability: `referenced` ──────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_canonicalize_referenced_singular_and_plural() -> None:
    """`referenced` and `references` both canonicalize to `referenced`, agent-agnostic."""
    for keyword in ("referenced", "references"):
        for agent in ("claude", "antigravity", "codex"):
            assert canonicalize_capability(RunContext(), keyword, agent, None) == "referenced"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_is_capability_keyword_recognizes_referenced() -> None:
    """`referenced` and `references` are accepted as capability keywords by every agent."""
    for keyword in ("referenced", "references"):
        for agent in ("claude", "antigravity"):
            assert is_capability_keyword(RunContext(), keyword, agent, None) is True


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_list_referenced_enumerates_link_reached_files(tmp_path: Path) -> None:
    """`ails check referenced` returns files reached only via `[text](path)` markdown links."""
    # Project root with a CLAUDE.md linking to arch.md
    (tmp_path / "CLAUDE.md").write_text("# Project\n\nSee [arch](arch.md) for design.\n", encoding="utf-8")
    (tmp_path / "arch.md").write_text("# Arch\n", encoding="utf-8")
    # Opt-in to generic scanning so the link-walker runs
    (tmp_path / ".ails").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")

    targets = list_capability_targets(
        RunContext(),
        "claude",
        "referenced",
        tmp_path,
        load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
    )
    names = {p.name for p in targets}
    # arch.md was reached via markdown link → classified `referenced` → listed
    assert "arch.md" in names
    # CLAUDE.md is the source (file_type: main) — not referenced
    assert "CLAUDE.md" not in names


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_list_referenced_empty_when_no_links(tmp_path: Path) -> None:
    """No markdown links → no referenced targets, even with generic_scanning on."""
    (tmp_path / "CLAUDE.md").write_text("# Project\n\nNo links here.\n", encoding="utf-8")
    (tmp_path / ".ails").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")

    assert (
        list_capability_targets(
            RunContext(),
            "claude",
            "referenced",
            tmp_path,
            load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
        )
        == []
    )


# ── Strict-main fold: `main` does NOT enumerate nested CLAUDE.md ──────


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_main_fold_excludes_nested_child_instruction(tmp_path: Path) -> None:
    """`ails check main` enumerates only root-level main (+ override), not nested CLAUDE.md."""
    (tmp_path / "CLAUDE.md").write_text("# Root\n", encoding="utf-8")
    nested = tmp_path / "subdir"
    nested.mkdir()
    (nested / "CLAUDE.md").write_text("# Nested\n", encoding="utf-8")

    targets = list_capability_targets(
        RunContext(), "claude", "main", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
    )
    rels = sorted(p.relative_to(tmp_path).as_posix() for p in targets)
    assert "CLAUDE.md" in rels
    assert "subdir/CLAUDE.md" not in rels


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_child_instruction_capability_still_enumerates_nested(tmp_path: Path) -> None:
    """`ails check child_instruction` continues to enumerate subdir CLAUDE.md."""
    (tmp_path / "CLAUDE.md").write_text("# Root\n", encoding="utf-8")
    nested = tmp_path / "subdir"
    nested.mkdir()
    (nested / "CLAUDE.md").write_text("# Nested\n", encoding="utf-8")

    targets = list_capability_targets(
        RunContext(),
        "claude",
        "child_instruction",
        tmp_path,
        load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
    )
    rels = sorted(p.relative_to(tmp_path).as_posix() for p in targets)
    assert "subdir/CLAUDE.md" in rels


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_main_fold_includes_override_when_present(tmp_path: Path) -> None:
    """`ails check main` folds in `override` (CLAUDE.local.md) alongside main."""
    (tmp_path / "CLAUDE.md").write_text("# Root\n", encoding="utf-8")
    (tmp_path / "CLAUDE.local.md").write_text("# Local override\n", encoding="utf-8")

    targets = list_capability_targets(
        RunContext(), "claude", "main", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
    )
    rels = sorted(p.relative_to(tmp_path).as_posix() for p in targets)
    assert "CLAUDE.md" in rels
    assert "CLAUDE.local.md" in rels


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_capability_targets_skip_vendored_folders(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text("# Root\n", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "CLAUDE.md").write_text("# Sub\n", encoding="utf-8")
    vendored = tmp_path / "node_modules" / "pkg"
    vendored.mkdir(parents=True)
    (vendored / "CLAUDE.md").write_text("Never touch this vendored file.\n", encoding="utf-8")
    nested = list_capability_targets(
        RunContext(),
        "claude",
        "child_instruction",
        tmp_path,
        load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
    )
    assert [p.relative_to(tmp_path).as_posix() for p in nested] == ["sub/CLAUDE.md"]
    everything = list_capability_targets(
        RunContext(), "claude", "main", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
    )
    assert all("node_modules" not in p.parts for p in everything)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_symlinked_declared_folder_is_listed(tmp_path: Path) -> None:
    (tmp_path / ".agents" / "skills" / "foo").mkdir(parents=True)
    (tmp_path / ".agents" / "skills" / "foo" / "SKILL.md").write_text("# foo\n")
    (tmp_path / ".claude").mkdir()
    try:
        (tmp_path / ".claude" / "skills").symlink_to(Path("..") / ".agents" / "skills", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks cannot be created here")
    targets = list_capability_targets(
        RunContext(), "claude", "skills", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
    )
    assert [t.relative_to(tmp_path).as_posix() for t in targets] == [".claude/skills/foo/SKILL.md"]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_literal_pattern_is_found_without_a_walk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from reporails_cli.core.discovery import walk

    (tmp_path / "CLAUDE.md").write_text("# x\n")
    (tmp_path / "big" / "deep").mkdir(parents=True)
    (tmp_path / "big" / "deep" / "f.md").write_text("x\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "AGENTS.md").write_text("x\n")
    monkeypatch.setattr(walk, "_walk", lambda *a, **k: pytest.fail("walked"))
    skip = parse_run_exclusions(tmp_path, ["node_modules"], ())
    assert list(walk.walk_glob_matches(tmp_path, "/CLAUDE.md", skip)) == [tmp_path / "CLAUDE.md"]
    assert list(walk.walk_glob_matches(tmp_path, "node_modules/AGENTS.md", skip)) == []
    assert list(walk.walk_glob_matches(tmp_path, "missing.md", skip)) == []
