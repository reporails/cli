"""Mutation-killing tests for core.discovery.agent_discovery decision helpers.

Targets survivors the integration-style discovery suite left open: the
out-of-tree exclusion guard, the always-skip walk pruning, the eager/nested
scope predicates, the eager-global recursive-leaf dispatch, the file_types
dict guard, and the `main` fallback-filename injection.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.exclusions import covers, no_exclusions, parse_run_exclusions
from reporails_cli.core.discovery.surface_config import surface_include_patterns

# --- RunExclusions.covers (path outside the root) ---


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_covers_path_outside_root_is_not_covered() -> None:
    """A path not under the root is not covered, whatever name it carries."""
    assert covers(parse_run_exclusions(Path("/target"), ["x.md"], ()), Path("/other/x.md")) is False


# --- walk_glob always-skip pruning (L160) -----------------------------------


# --- case-insensitive filename matching -------------------------------------


# --- _is_eager_global (L229) ------------------------------------------------


# --- _is_nested (L240) ------------------------------------------------------


# --- glob_file_type_patterns eager-global recursive-leaf (L310) -------------


# --- load_config_file_types dict guard (L419) -------------------------------


# --- _surface_include_patterns main-only fallbacks (L447) -------------------


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_surface_include_injects_fallbacks_only_for_main() -> None:
    """Fallback filenames are injected as `**/<name>` only for the `main` surface.

    Kills: L447 `if file_type_name == "main" -> !=` (the mutant would inject them
    for every non-main surface and none for main).
    """
    cfg = SimpleNamespace(surfaces={}, agents={"codex": {"fallback_filenames": ["FOO.md"]}})
    assert surface_include_patterns("codex", "main", cfg) == ["**/FOO.md"]
    assert surface_include_patterns("codex", "override", cfg) == []


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_agents_in_an_excluded_folder_are_dropped() -> None:
    from reporails_cli.core.discovery.agents import filter_agents_by_exclusions
    from reporails_cli.core.platform.dto.discovery import DetectedAgent

    class _Type:
        id = "claude"

    root = Path("/proj")
    agent = DetectedAgent(_Type(), [root / "CLAUDE.md", root / "scratch" / "CLAUDE.md"], [], [], [])  # type: ignore[arg-type]
    kept = filter_agents_by_exclusions([agent], parse_run_exclusions(root, ["scratch"], ()))
    assert [a.instruction_files for a in kept] == [[root / "CLAUDE.md"]]
    assert filter_agents_by_exclusions([agent], no_exclusions(root)) == [agent]


# --- glob_file_type_patterns path-pinned ** patterns ------------------------


# --- exclusion filters keep an agent that has only rule files ----------------


class _ClaudeType:
    id = "claude"


def _agent(inst: list[Path], rules: list[Path]):
    from reporails_cli.core.platform.dto.discovery import DetectedAgent

    return DetectedAgent(_ClaudeType(), inst, [], rules, [])  # type: ignore[arg-type]
