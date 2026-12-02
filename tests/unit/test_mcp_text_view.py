"""The `validate` text view: its sections, the locations budget, determinism, and notices once."""

from __future__ import annotations

from typing import Any

import pytest

from reporails_cli.formatters.mcp_view import (
    render_text_view,
    unseen_notices,
)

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
def test_paid_view_renders_every_section_in_order() -> None:
    text = render_text_view({}, _paid_payload())
    lines = text.split("\n")
    assert lines[0] == "validate: tier pro · score 8.8/10 · 422 findings · level L5 · 1 files"
    assert lines[1] == "compression: 422 findings → 19 rewrites · 31 move your score · 287 cosmetic"
    assert "notices:" in lines and "  - warn: Payment failed (https://pay.example)" in lines
    assert "  - Main · score 9.1 · 12 findings · 1 files" in lines
    assert "workflow.summary: Rewrite 1 location." in lines
    assert "workflow.targets: @main · 1 of 4 locations" in lines
    assert "  1 | main | dir1/CLAUDE.md | gate_mover | 12 | dir1/CLAUDE.md" in lines
    assert "  - code: leave-it" in lines and "    reason: Kept as is." in lines
    assert lines.index("    reason: Kept as is.") == lines.index("  - code: leave-it") + 1
    assert "    rules: Vague wording ([CORE:C:0001](https://docs.example/c1)) \u00d73; X:1 \u00d71" in lines
    assert lines[-1] == "truncated.hint: Call remedy_brief."
    order = [
        text.index(k)
        for k in ("validate:", "compression:", "notices:", "surface_health:", "workflow.summary:", "truncated.hint:")
    ]
    assert order == sorted(order)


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
def test_notice_shows_once_per_state() -> None:
    seen: set[str] = set()
    first = unseen_notices(_paid_payload(), seen)
    second = unseen_notices(_paid_payload(), seen)
    assert "notices:" in render_text_view({}, first)
    assert "notices:" not in render_text_view({}, second)
    assert second["notices"] == []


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
