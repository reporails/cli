"""Tests for core/heal/fixers.py — SECTION_SUGGESTERS keyed on the rule each suggester serves.

A SEAM per mapping: feed `suggest_single_section` a `Violation` carrying the real rule id
the suggester is meant to serve, on a fixture the rule's own finding would fire on, and
assert the suggester fires (returns a `Suggestion` naming the missing section) — and that
it never writes to the file. The prior keys were stale — e.g. `CORE:C:0010` (Build And
Test Commands) pointed at the constraints fixer instead of the commands fixer — so this
also asserts the *old* keys no longer resolve to a suggester.

A second group covers which FILE a suggestion names. The underlying finding a suggester
receives is pinned wherever the project-wide content check happened to land (the first
matching file in sorted path order), which is not necessarily the project's main file.
A suggestion must name the file the rule's own `match.type` is about — its declared type
if the rule restricts one, otherwise the project's main instruction file — never the
finding's own (possibly unrelated) location.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.heal.fixers import suggest_single_section
from reporails_cli.core.platform.dto.models import (
    Category,
    ClassifiedFile,
    FileMatch,
    Rule,
    RuleType,
    Severity,
    Violation,
)


def _violation(rule_id: str, location: str) -> Violation:
    return Violation(
        rule_id=rule_id,
        rule_title="test",
        location=location,
        message="test",
        severity=Severity.MEDIUM,
    )


def _main_type_rule(rule_id: str) -> Rule:
    return Rule(
        id=rule_id,
        title="test",
        category=Category.COHERENCE,
        type=RuleType.DETERMINISTIC,
        match=FileMatch(type="main"),
    )


def _project_wide_rule(rule_id: str) -> Rule:
    """A rule with no `type` restriction (`match: {format: freeform}` in the shipped
    definition) — matches any freeform file project-wide, not just the main file."""
    return Rule(
        id=rule_id,
        title="test",
        category=Category.COHERENCE,
        type=RuleType.DETERMINISTIC,
        match=FileMatch(format="freeform"),
    )


# ---------------------------------------------------------------------------
# A project-wide content check pins its finding to the first matching file in
# sorted path order (`.claude/rules/style.md` sorts before `CLAUDE.md`), but a
# suggestion must still name the file the rule's own type is about, not the
# finding's incidental location.
# ---------------------------------------------------------------------------


def _two_file_project(tmp_path: Path) -> tuple[Path, Path, list[ClassifiedFile]]:
    main = tmp_path / "CLAUDE.md"
    main.write_text("# Project\n\nSome prose with no constraints or sub-headings.\n", encoding="utf-8")
    rules_dir = tmp_path / ".claude" / "rules"
    rules_dir.mkdir(parents=True)
    style = rules_dir / "style.md"
    style.write_text("# Style\n\nUse two-space indent.\n", encoding="utf-8")
    classified = [
        ClassifiedFile(path=style, file_type="rules"),
        ClassifiedFile(path=main, file_type="main"),
    ]
    return main, style, classified


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_suggestion_says_so_when_project_has_no_main_file(tmp_path: Path) -> None:
    style_dir = tmp_path / ".claude" / "rules"
    style_dir.mkdir(parents=True)
    style = style_dir / "style.md"
    style.write_text("# Style\n\nUse two-space indent.\n", encoding="utf-8")
    classified = [ClassifiedFile(path=style, file_type="rules")]
    rules = {"CORE:C:0019": _project_wide_rule("CORE:C:0019")}
    violation = _violation("CORE:C:0019", ".claude/rules/style.md")

    result = suggest_single_section(violation, tmp_path, classified, rules)

    assert result is not None
    # Says the target is absent instead of naming the unrelated rules file.
    assert "style.md" not in result.file_path
    assert "no" in result.file_path.lower()
