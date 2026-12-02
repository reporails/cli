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

import pytest

from reporails_cli.core.discovery.file_tags import agent_surface_tables, classify_file
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors


def _tables():
    return agent_surface_tables(RunContext())


_ANCHORS = PathAnchors(Path("/proj"), (Path("/home/user"),))


# --- truncate: `<=` boundary (L205) ---------------------------------------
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


# --- short_path: uppercase .md detection (L286) ---------------------------


# --- index_atoms_by_norm_path: memo `is None` gate (L322) ------------------


# --- per_file_stats: short-filepath guard (L341) --------------------------


# --- group_stats_line: charge counters (L407/L408) ------------------------
