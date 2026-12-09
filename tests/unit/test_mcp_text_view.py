"""The `validate` text view: its sections, the locations budget, determinism, and notices once."""

from __future__ import annotations

from typing import Any

import pytest

from reporails_cli.formatters.mcp_view import (
    locations_block,
    render_text_view,
)

pytestmark = pytest.mark.module("src/reporails_cli/formatters/mcp_view.py")

RULES = {"CORE:C:0001": {"title": "Vague wording", "url": "https://docs.example/c1"}}


def _location(order: int, kind: str = "main", files: list[str] | None = None) -> dict[str, Any]:
    return {
        "order": order,
        "kind": kind,
        "element": f"dir{order}/CLAUDE.md",
        "importance": "gate_mover",
        "finding_count": 12,
        "files": files if files is not None else [f"dir{order}/CLAUDE.md"],
    }


def _paid_payload() -> dict[str, Any]:
    return {
        "tier": "pro",
        "quality": 8.8,
        "level": "L5",
        "stats": {"total_findings": 422},
        "compression": {"findings": 422, "locations": 19, "moves_score": 31, "cosmetic": 287},
        "offline": False,
        "notices": [{"id": "pay", "level": "warn", "text": "Payment failed", "url": "https://pay.example"}],
        "surface_health": [{"name": "Main", "score": 9.1, "file_count": 1, "finding_count": 12}],
        "workflow": {
            "summary": "Rewrite 1 location.",
            "targets": {"tokens": ["@main"], "locations": 1, "of": 4},
            "locations": [_location(1)],
            "listed": [
                {
                    "code": "leave-it",
                    "reason": "Kept as is.",
                    "rules": [{"rule": "CORE:C:0001", "count": 3}, {"rule": "X:1", "count": 1}],
                }
            ],
        },
        "rules": RULES,
        "truncated": {"hint": "Call remedy_brief."},
    }


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_promo_notice_is_labelled_promo_and_the_rest_keep_their_level() -> None:
    notices = [
        {"id": "ad", "level": "info", "text": "Fixture promo", "url": "https://ad.example", "kind": "promo"},
        {"id": "pay", "level": "warn", "text": "Payment failed", "url": "", "kind": "notice"},
        {"id": "ends", "level": "info", "text": "Pro ends soon", "url": "", "kind": "notice"},
        {"id": "old", "level": "warn", "text": "No kind here"},
    ]
    lines = render_text_view({}, {"notices": notices}).split("\n")
    assert lines == [
        "notices:",
        "  - promo: Fixture promo (https://ad.example)",
        "  - warn: Payment failed",
        "  - info: Pro ends soon",
        "  - warn: No kind here",
    ]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_preservation_and_feedback_view() -> None:
    payload = {
        "rules": RULES,
        "preservation": {
            "ok": False,
            "score_before": 7.1,
            "score_after": 8.0,
            "introduced": 3,
            "lost_instructions": [{"line": 4, "text": "Run tests"}],
            "padded_lines": [],
            "removed_structure": {"table_rows": 0, "fences": 0},
            "made_direct": [{"before": "prefer X", "after": "use X"}],
            "kept": {"instructions": 40, "table_rows": 2, "list_items": 9, "headings": 5, "fences": 0, "links": 3},
        },
        "feedback": [
            {
                "rule": "CORE:C:0001",
                "line": 12,
                "message": "Be specific",
                "op": "direct",
                "impact_tier": "gate_mover",
            }
        ],
    }
    lines = render_text_view({}, payload).split("\n")
    assert lines[0] == "preservation.ok: false · score_before 7.1 · score_after 8.0 · introduced 3"
    assert lines[1] == 'preservation.lost_instructions: [{"line":4,"text":"Run tests"}]'
    assert lines[2] == 'preservation.made_direct: [{"before":"prefer X","after":"use X"}]'
    assert (
        lines[3] == "preservation.kept: instructions 40 · table_rows 2 · list_items 9 · headings 5 · fences 0 · links 3"
    )
    assert not any(line.startswith(("preservation.padded_lines", "preservation.removed_structure")) for line in lines)
    assert lines[4:] == [
        "feedback:",
        "  - gate_mover Vague wording ([CORE:C:0001](https://docs.example/c1)) line 12 — Be specific — op: direct",
    ]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_locations_block_all_rows_when_they_fit() -> None:
    lines = locations_block([_location(i) for i in range(1, 6)])
    assert len(lines) == 6 and not any("listed in full once" in line for line in lines)


def _finding(rule: str, line: int, **extra: Any) -> dict[str, Any]:
    return {
        "rule": rule,
        "file": "dir1/CLAUDE.md",
        "line": line,
        "op": "split",
        "expect": {},
        "impact_tier": "gate_mover",
        "members": [],
        **extra,
    }


@pytest.mark.unit
@pytest.mark.subsys_server
def test_the_text_view_names_the_agent_that_loads_an_unchecked_target_by_its_display_name() -> None:
    payload = {
        **_paid_payload(),
        "not_evaluated": [{"kind": "file", "file": "AGENTS.md", "reason": "other_agent", "agent": "codex"}],
    }
    assert "AGENTS.md not checked: loaded by Codex CLI; check it with --agent codex" in render_text_view(
        {"codex": "Codex CLI"}, payload
    )
