"""A settings, hook or MCP config file takes no rewrite location; its findings are listed."""

from __future__ import annotations

from pathlib import Path
from typing import Any


from reporails_cli.core.platform.adapters.workflow_wire import deserialize_workflow
from reporails_cli.core.platform.dto.run import PathAnchors

ANCHORS = PathAnchors(Path("/project"), (Path("/home/user"),))

CFG = ".claude/settings.local.json"
RULE_A = "CORE:E:0004"
RULE_B = "CORE:D:0003"


def _row(rule: str, file: str, line: int = 2) -> dict[str, Any]:
    return {
        "rule": rule, "file": file, "line": line, "pi": 0, "message": "m", "remedy": "r",
        "impact_tier": "gate_mover", "members": [],
    }  # fmt: skip


def _loc(order: int, kind: str, files: list[str], rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"order": order, "element": files[0], "kind": kind, "loading": "always", "files": files, "findings": rows}


def _wf(locations: list[dict[str, Any]], listed: list[dict[str, Any]] | None = None) -> Any:
    wf = deserialize_workflow({"workflow": {"summary": "stale", "locations": locations, "listed": listed or []}})
    assert wf is not None
    return wf
