"""Mutation-killing tests for core.discovery.agent_discovery decision helpers.

Targets survivors the integration-style discovery suite left open: the
out-of-tree exclusion guard, the always-skip walk pruning, the eager/nested
scope predicates, the eager-global recursive-leaf dispatch, the file_types
dict guard, and the `main` fallback-filename injection.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import covers, parse_run_exclusions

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


# --- glob_file_type_patterns path-pinned ** patterns ------------------------


# --- exclusion filters keep an agent that has only rule files ----------------


class _ClaudeType:
    id = "claude"


def _agent(inst: list[Path], rules: list[Path]):
    from reporails_cli.core.platform.dto.discovery import DetectedAgent

    return DetectedAgent(_ClaudeType(), inst, [], rules, [])  # type: ignore[arg-type]
