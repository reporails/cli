"""Which channel `validate` answers on: a Pro reply is one text block, everything else keeps JSON + structured."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from reporails_cli.interfaces.mcp import server
from reporails_cli.interfaces.mcp.server import build_server
from tests.fake_models import no_models

pytestmark = pytest.mark.module(
    "src/reporails_cli/interfaces/mcp/server.py",
    "src/reporails_cli/formatters/mcp_view.py",
)

_WORKFLOW = {
    "summary": "Rewrite 1 location.",
    "locations": [
        {
            "order": 1,
            "element": "CLAUDE.md",
            "kind": "main",
            "loading": "always",
            "files": ["CLAUDE.md"],
            "importance": "gate_mover",
            "findings": [{"rule": "CORE:C:0001", "line": 3, "message": "m", "remedy": "r", "impact_tier": "cosmetic"}],
            "relations": [],
        }
    ],
}


def _call(tmp_path: Path, monkeypatch, payload: dict[str, Any], **arguments: Any):
    server.validate_states.clear()
    monkeypatch.setattr(
        server, "run_pipeline_for_path", lambda path, full=False, named=frozenset(), **_k: (dict(payload), None, None)
    )
    return asyncio.run(build_server(no_models()).call_tool("validate", {"path": str(tmp_path), **arguments}))


def _paid() -> dict[str, Any]:
    return {
        "tier": "pro",
        "level": "L2",
        "quality": 8.0,
        "stats": {"total_findings": 1},
        "files": {"CLAUDE.md": {"count": 1, "findings": [{"rule": "CORE:C:0001", "line": 3}]}},
        "workflow": _WORKFLOW,
    }


@pytest.mark.subsys_mcp
@pytest.mark.subsys_plugin_ux
@pytest.mark.unit
@pytest.mark.subsys_server
def test_paid_workflow_reply_is_one_text_block(tmp_path: Path, monkeypatch) -> None:
    result = _call(tmp_path, monkeypatch, _paid())
    assert len(result.content) == 1
    assert result.structured_content is None
    assert result.content[0].text.startswith("validate: tier pro")
    assert "workflow.locations:" in result.content[0].text


@pytest.mark.subsys_mcp
@pytest.mark.subsys_plugin_ux
@pytest.mark.unit
@pytest.mark.subsys_server
def test_notice_appears_in_the_first_view_only(tmp_path: Path, monkeypatch) -> None:
    payload = {**_paid(), "notices": [{"id": "pay", "level": "warn", "text": "Payment failed", "url": ""}]}
    monkeypatch.setattr(
        server, "run_pipeline_for_path", lambda path, full=False, named=frozenset(), **_k: (dict(payload), None, None)
    )
    server.validate_states.clear()
    first = asyncio.run(build_server(no_models()).call_tool("validate", {"path": str(tmp_path)}))
    (tmp_path / "CLAUDE.md").write_text("# changed\n", encoding="utf-8")
    second = asyncio.run(build_server(no_models()).call_tool("validate", {"path": str(tmp_path)}))
    assert "Payment failed" in first.content[0].text
    assert "Payment failed" not in second.content[0].text
