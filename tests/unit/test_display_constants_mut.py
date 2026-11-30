"""Mutation-killing behavioral tests for formatters/text/display_constants.py.

Despite the module name, these are real pure helpers with behavioral contracts:
truncate boundary, path classification, friendly-name fallbacks, short-path
casing, the norm-path memo, the per-file guard, and the directive/constraint
counters. Each assertion reddens the moment the operator under it flips (verified
against the mutation probe). Cosmetic display strings carry no contract and are
left to the equivalent bucket.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.file_tags import agent_surface_tables, classify_file
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.utils.utils import path_key
from reporails_cli.formatters.text.display_constants import (
    friendly_name,
    group_stats_line,
    index_atoms_by_norm_path,
    per_file_stats,
    short_path,
    truncate,
)


def _tables():
    return agent_surface_tables(RunContext())


_ANCHORS = PathAnchors(Path("/proj"), (Path("/home/user"),))


# --- truncate: `<=` boundary (L205) ---------------------------------------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_truncate_keeps_text_at_exact_max_len() -> None:
    # len == max_len must pass through untouched; `<` would clip + ellipsize.
    assert truncate("abcde", 5) == "abcde"


# --- classify_file: structural-dir predicates (L217/L220/L222) -------------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_classify_file_non_skill_in_skills_dir_is_plain_file() -> None:
    # `and`->`or` would tag any file under skills/ as a skill.
    assert classify_file(_tables(), "skills/foo/helper.md") == "file"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_classify_file_skill_md_in_skills_dir() -> None:
    # `==`->`!=` on the SKILL.md name check would drop the real skill.
    assert classify_file(_tables(), "skills/foo/SKILL.md") == "skills:foo"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_classify_file_non_md_in_agents_dir_is_plain_file() -> None:
    # `and`->`or` would tag a non-.md file under agents/ as an agent.
    assert classify_file(_tables(), "agents/foo.txt") == "file"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_classify_file_non_md_in_rules_dir_is_plain_file() -> None:
    # `and`->`or` would tag a non-.md file under rules/ as a rule.
    assert classify_file(_tables(), "rules/foo.txt") == "file"


# --- _classify_by_name via classify_file: root vs nested (L243) ------------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_classify_file_root_main_name_is_main() -> None:
    # single-component path (len(parts) == 1) is `main`; `<` would call it nested.
    assert classify_file(_tables(), "CLAUDE.md") == "main"
    assert classify_file(_tables(), "GEMINI.md") == "main"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize("path", [".gemini/extensions/acme/GEMINI.md", ".gemini/extensions/acme/AGENTS.md"])
def test_classify_file_main_name_inside_a_config_surface_is_config(path: str) -> None:
    assert classify_file(_tables(), path) == "config"


# --- friendly_name: nested/relative + parent fallbacks (L258/L261) ---------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_nested_returns_full_relative_path() -> None:
    # `==`->`!=` on the tag check drops the full-path nested branch.
    assert friendly_name("packages/web/CLAUDE.md", "nested") == "packages/web/CLAUDE.md"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_non_nested_uses_parent_slash_name() -> None:
    # `and`->`or` on the nested guard would emit the full posix path here.
    assert friendly_name("a/b/c.md", "main") == "b/c.md"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_root_file_is_bare_name() -> None:
    # empty parent.name: `and`->`or` would prepend a bare "/".
    assert friendly_name("file.md", "file") == "file.md"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_uses_parent_dir_when_present() -> None:
    # `!=`->`==` on the parent-dir check would drop the "web/" prefix.
    assert friendly_name("web/file.md", "file") == "web/file.md"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_two_files_never_share_a_label() -> None:
    listed = [".codex/hooks.json", "svc/.codex/hooks.json", "pkg/app/.codex/config.toml", ".codex/config.toml"]
    assert [friendly_name(f, "config", None, listed) for f in listed] == listed
    # no collision: the short label stays
    assert friendly_name("svc/docs/a.md", "file", None, ["svc/docs/a.md", "a/b.md"]) == "docs/a.md"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_lone_subfolder_dot_folder_file_shows_its_path() -> None:
    # `.codex/config.toml` alone would read as the project-root file.
    assert friendly_name("examples/x/.codex/config.toml", "config", None, ["examples/x/.codex/config.toml"]) == (
        "examples/x/.codex/config.toml"
    )
    assert friendly_name("svc/.codex/hooks.json", "config", None, ["svc/.codex/hooks.json", "a/b.md"]) == (
        "svc/.codex/hooks.json"
    )


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_root_dot_folder_file_keeps_its_label() -> None:
    assert friendly_name(".codex/config.toml", "config", None, [".codex/config.toml"]) == ".codex/config.toml"
    assert friendly_name(".claude/settings.json", "config", None, [".claude/settings.json"]) == (
        ".claude/settings.json"
    )


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_friendly_name_rule_under_root_dot_folder_keeps_parent_label() -> None:
    assert friendly_name(".claude/rules/a.md", "rules", None, [".claude/rules/a.md"]) == "rules/a.md"


# --- short_path: uppercase .md detection (L286) ---------------------------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_short_path_ignores_uppercase_non_md_component() -> None:
    # `and`->`or` would slice at the uppercase non-.md "Foo/" component.
    assert short_path("Foo/bar.txt", _ANCHORS) == "bar.txt"


# --- index_atoms_by_norm_path: memo `is None` gate (L322) ------------------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_index_atoms_groups_by_normalized_path() -> None:
    atoms = [SimpleNamespace(file_path="src/a.md"), SimpleNamespace(file_path="src/a.md")]
    result = index_atoms_by_norm_path(atoms, _ANCHORS)
    # `is`->`is not` skips the compute so every atom groups under a None key.
    assert None not in result
    assert result["src/a.md"] == atoms


# --- per_file_stats: short-filepath guard (L341) --------------------------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_per_file_stats_short_filepath_returns_empty() -> None:
    atom = SimpleNamespace(charge_value=1, ambiguous=False)
    index = {path_key("ab", _ANCHORS): [atom]}
    # len("ab") < 3 must short-circuit to ""; `or`->`and` would compute stats.
    assert per_file_stats("ab", object(), _ANCHORS, index) == ""


# --- group_stats_line: charge counters (L407/L408) ------------------------
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_group_stats_line_counts_directive_and_constraint() -> None:
    atoms = [
        SimpleNamespace(charge_value=1),
        SimpleNamespace(charge_value=-1),
        SimpleNamespace(charge_value=0),
    ]
    out = group_stats_line(atoms)
    # `==`->`!=` on either counter would report 2 instead of 1.
    assert "1 directive" in out
    assert "1 constraint" in out
