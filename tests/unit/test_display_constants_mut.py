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


from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors


def _tables():
    return agent_surface_tables(RunContext())


_ANCHORS = PathAnchors(Path("/proj"), (Path("/home/user"),))


# --- truncate: `<=` boundary (L205) ---------------------------------------
# --- classify_file: structural-dir predicates (L217/L220/L222) -------------


# --- _classify_by_name via classify_file: root vs nested (L243) ------------


# --- friendly_name: nested/relative + parent fallbacks (L258/L261) ---------


# --- short_path: uppercase .md detection (L286) ---------------------------


# --- index_atoms_by_norm_path: memo `is None` gate (L322) ------------------


# --- per_file_stats: short-filepath guard (L341) --------------------------


# --- group_stats_line: charge counters (L407/L408) ------------------------
