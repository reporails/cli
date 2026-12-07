"""Red-first tests for the MCP `validate` reply's top-level `rules` map.

A bare rule code (`CORE:E:0004`) means nothing to the coding agent reading the reply
through an MCP client — it needs the rule's title and a docs link. `with_rule_labels`
(wired into every `bound_validate_payload` return path) adds ONE `{<rule id>: {"title",
"url"}}` entry per rule id named anywhere in the reply — per-file findings, `top_rules`,
workflow findings/relations, and `workflow.listed` — never once per finding.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.formatters.mcp import bound_validate_payload

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_server,
    pytest.mark.module("src/reporails_cli/formatters/mcp.py"),
]

# Real bundled rule ids (framework/rules/core) so title/url actually resolve.
_KNOWN_1 = "CORE:E:0004"  # instruction-elaboration
_KNOWN_2 = "CORE:E:0003"  # formatting-regime
_UNKNOWN = "CORE:ZZ:9999"  # not a real rule — must be omitted, never crash


def _payload_with_findings() -> dict:
    return {
        "level": "L2",
        "tier": "pro",
        "stats": {"total": 3},
        "files": {
            "a.md": {
                "findings": [
                    {"line": 1, "rule": _KNOWN_1, "message": "m1"},
                    {"line": 2, "rule": _KNOWN_2, "message": "m2"},
                ],
                "count": 2,
            },
            "b.md": {
                "findings": [{"line": 1, "rule": _KNOWN_1, "message": "m3"}],
                "count": 1,
            },
        },
        "workflow": {
            "summary": "s",
            "escape": "e",
            "locations": [
                {
                    "order": 1,
                    "element": "AGENTS.md",
                    "kind": "main",
                    "loading": "always",
                    "files": ["AGENTS.md"],
                    "importance": "gate_mover",
                    "findings": [
                        {"rule": _KNOWN_1, "file": "AGENTS.md", "line": 1, "pi": 0, "message": "m", "remedy": "r"}
                    ],
                    "relations": [],
                }
            ],
            "listed": [{"rule": _KNOWN_2, "reason": "long", "count": 5}],
        },
    }


@pytest.mark.subsys_mcp
@pytest.mark.unit
@pytest.mark.subsys_server
def test_bound_validate_payload_carries_rules_from_workflow_listed_when_findings_are_withheld() -> None:
    """Workflow-first mode withholds per-file findings entirely, but `workflow.listed` still
    names its rule — that rule must still resolve into `rules`."""
    payload = _payload_with_findings()
    # Force many files so per-file findings are withheld (workflow-first), leaving `listed`
    # (CORE:E:0003) as the only surviving rule mention alongside the one indexed location's
    # true finding_count (no findings/relations survive the index).
    bounded = bound_validate_payload(RunContext(), payload, max_files=1)
    assert bounded["files"] == {} or all(e["findings"] == [] for e in bounded["files"].values())
    assert _KNOWN_2 in bounded["rules"], "workflow.listed's rule must still resolve"
