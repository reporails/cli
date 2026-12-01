"""The surface scoring calls with the run-level inputs a test does not vary: agent-config tables and skill lookup."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text.display_constants import Element, element_namer, skill_lookup
from reporails_cli.formatters.text.health import SurfaceHealth
from reporails_cli.formatters.text.item_scorecard import compute_item_scores
from reporails_cli.formatters.text.scorecard import compute_surface_scores


def surface_scores(
    result: CombinedResult,
    project_root: Path,
    home: Path,
    *,
    ruleset_map: RulesetMap | None = None,
    file_type_by_path: dict[str, str] | None = None,
    skill_of: dict[str, str] | None = None,
) -> list[SurfaceHealth]:
    """`compute_surface_scores` over the tables of a fresh run and, unless given, the skill lookup of the map."""
    run = RunContext()
    anchors = PathAnchors(project_root, (home,))
    return compute_surface_scores(
        agent_surface_tables(run),
        result,
        anchors,
        ruleset_map=ruleset_map,
        file_type_by_path=file_type_by_path,
        skill_of=skill_lookup(run, ruleset_map, anchors) if skill_of is None else skill_of,
    )


def item_scores(
    result: CombinedResult,
    ruleset_map: RulesetMap | None,
    project_root: Path,
    home: Path,
    skill_of: dict[str, str] | None = None,
) -> list[SurfaceHealth]:
    """`compute_item_scores` over, unless given, the skill lookup of the map."""
    anchors = PathAnchors(project_root, (home,))
    lookup = skill_lookup(RunContext(), ruleset_map, anchors) if skill_of is None else skill_of
    return compute_item_scores(result, ruleset_map, anchors, lookup)


def namer(ruleset_map: RulesetMap | None, project_root: Path, home: Path) -> Callable[[str], Element]:
    """`element_namer` over the skill lookup of the map."""
    anchors = PathAnchors(project_root, (home,))
    return element_namer(ruleset_map, anchors, skill_lookup(RunContext(), ruleset_map, anchors))
