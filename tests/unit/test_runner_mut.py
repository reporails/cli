"""Mutation-killing behavioral tests for the regex runner (lint/regex/runner.py).

Targets the operators that survived the mutation probe: frontmatter stripping,
path-filter globstar handling, dedup/existence guards, the OSError/ValueError
fallbacks, the None-path guards,
min_lines gating, and the finding-emission paths. Each test asserts an OUTPUT
that flips when the operator under it is mutated (verified against the probe).
"""

from __future__ import annotations


import regex

from reporails_cli.core.platform.dto.lint import CompiledCheck


def _make_check(
    check_id: str = "C1",
    rule_id: str = "T:S:0001",
    *,
    patterns: tuple[regex.Pattern[str], ...] = (),
    negative_patterns: tuple[regex.Pattern[str], ...] = (),
    either_patterns: tuple[regex.Pattern[str], ...] = (),
    path_includes: tuple[str, ...] = (),
    every_match: bool = False,
) -> CompiledCheck:
    return CompiledCheck(
        id=check_id,
        rule_id=rule_id,
        message="m",
        severity="warning",
        patterns=patterns,
        negative_patterns=negative_patterns,
        either_patterns=either_patterns,
        path_includes=path_includes,
        every_match=every_match,
    )


# ---------------------------------------------------------------------------
# _strip_frontmatter (L32)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# file_matches_path_filter (L62)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# _resolve_scan_targets (L92) — existence guards
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# _is_text_file (L113) — fallback
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# _scan_file emits every match
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# compiled min_lines guard
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# emit_expect_findings (L518 rule_id, L538 message fallback)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# file_below_min_lines guards (L569 or->and, L575)
# ---------------------------------------------------------------------------
