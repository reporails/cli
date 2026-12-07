"""Red-first tests for the MCP `validate` output-size envelope.

The full per-file finding set on a large repo blew the single-line JSON `validate` result
past the harness per-tool-result token cap. `bound_validate_payload` caps the enumerated
findings (top-N per file, top files) while keeping every aggregate field whole, with a
`truncated` marker and a `full=true` opt-in. With a paid `workflow` present, the reply
carries the location index only (no findings/relations — those come from
`remedy_brief(path, location)`).
"""

from __future__ import annotations

import json

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.formatters.listed_reasons import listed_reason_text
from reporails_cli.formatters.mcp import bound_validate_payload

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_server,
    pytest.mark.module(
        "src/reporails_cli/formatters/mcp.py",
        "src/reporails_cli/formatters/listed_reasons.py",
    ),
]


def _big_payload(n_files: int, per_file: int) -> dict:
    return {
        "level": "L2",
        "tier": "free",
        "stats": {"total": n_files * per_file},
        "surface_health": [{"name": "agents", "score": 4, "finding_count": n_files * per_file}],
        "files": {
            f"file_{i}.md": {
                "findings": [{"line": j, "rule": "CORE:S:0001", "message": "x" * 200} for j in range(per_file)],
                "count": per_file,
            }
            for i in range(n_files)
        },
    }


def _workflow_payload(n_locations: int) -> dict:
    payload = _big_payload(n_files=2, per_file=2)
    payload["tier"] = "pro"
    payload["workflow"] = {
        "summary": "s",
        "escape": "e",
        "locations": [
            {
                "order": i,
                "element": f"the `skill-{i}` skill",
                "kind": "skills",
                "loading": "on_invocation",
                "files": [f"skills/s{i}/SKILL.md"],
                "importance": "gate_mover",
                "findings": [
                    {
                        "rule": "CORE:C:0042",
                        "file": f"skills/s{i}/SKILL.md",
                        "line": 1,
                        "pi": 0,
                        "message": "m",
                        "remedy": "r",
                    }
                ],
                "relations": [],
            }
            for i in range(1, n_locations + 1)
        ],
    }
    return payload


_INDEX_KEYS = {"order", "element", "kind", "loading", "files", "importance", "finding_count"}


def _cross_file_rows(n: int) -> list[dict]:
    return [
        {
            "file_1": f"skills/a{i % 7}/SKILL.md",
            "file_2": "tests/CLAUDE.md",
            "line_1": i,
            "line_2": 3,
            "type": "overlap",
        }
        for i in range(n)
    ]


def _cross_file_coordinate_rows(n: int) -> list[dict]:
    return [
        {"file_1": f"skills/a{i % 7}/SKILL.md", "file_2": "tests/CLAUDE.md", "type": "overlap", "count": i}
        for i in range(n)
    ]


@pytest.mark.subsys_mcp
@pytest.mark.unit
@pytest.mark.subsys_server
def test_envelope_caps_cross_file_coordinates_like_cross_file():
    """`cross_file_coordinates` (the unpaid-tier sibling of `cross_file` — file-pair + count,
    no line numbers) is enumeration too, and was left completely uncapped (a free reply
    used to carry 46 uncapped rows). It gets the same top-slice
    treatment, with the true total surviving in `stats` and the cut noted in `truncated`."""
    payload = _big_payload(n_files=2, per_file=2)
    payload["cross_file_coordinates"] = _cross_file_coordinate_rows(300)

    bounded = bound_validate_payload(RunContext(), payload, cross_file_coord_limit=25)

    assert bounded["cross_file_coordinates"] == payload["cross_file_coordinates"][:25]
    assert bounded["truncated"]["cross_file_coordinates_shown"] == 25
    assert bounded["truncated"]["cross_file_coordinates_total"] == 300
    assert "full=true" in bounded["truncated"]["hint"]


@pytest.mark.subsys_mcp
@pytest.mark.unit
@pytest.mark.subsys_server
def test_envelope_gives_an_unknown_reason_code_the_neutral_sentence():
    payload = _workflow_payload(n_locations=3)
    payload["workflow"]["listed"] = [{"rule": "CORE:E:0004", "reason": "brand-new-code", "count": 4}]

    listed = bound_validate_payload(RunContext(), payload)["workflow"]["listed"]

    assert listed == [
        {
            "code": "brand-new-code",
            "reason": listed_reason_text("brand-new-code"),
            "rules": [{"rule": "CORE:E:0004", "count": 4}],
        }
    ]
    assert listed_reason_text("brand-new-code") == listed_reason_text("another-new-code")
    assert listed_reason_text("brand-new-code") != listed_reason_text("no-gain")


def _large_targeted_payload(n_locations: int = 3, n_findings: int = 60) -> dict:
    """A targeted workflow whose locations each hold many findings, every one nesting members."""
    payload = _workflow_payload(n_locations=n_locations)
    payload["workflow"]["targets"] = {
        "tokens": ["skills"],
        "locations": list(range(1, n_locations + 1)),
        "of": n_locations,
    }
    for loc in payload["workflow"]["locations"]:
        loc["findings"] = [
            {
                "rule": "CORE:C:0058",
                "file": loc["files"][0],
                "line": n,
                "pi": n,
                "message": "x" * 150,
                "remedy": "y" * 150,
                "members": [
                    {
                        "rule": "CORE:C:0042",
                        "file": loc["files"][0],
                        "line": n,
                        "message": "m" * 100,
                        "remedy": "r" * 100,
                    }
                    for _ in range(3)
                ],
            }
            for n in range(n_findings)
        ]
    return payload


def _reply_size(reply: dict) -> int:
    return len(json.dumps({k: v for k, v in reply.items() if k != "rules"}, separators=(",", ":")))
