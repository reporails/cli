"""`validate(path=<file>)` on a briefed file counts the findings the rewrite introduced.

`remedy_brief` records the per-rule counts of the briefed file's findings; the later
`preservation` block carries `introduced`: for each rule, how many findings the file has now
beyond the count it had at the brief, summed (a rule that fell never subtracts).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.interfaces.mcp import remedy_brief
from reporails_cli.interfaces.mcp.preservation import with_preservation
from tests.fake_models import no_models
from tests.fake_ruleset_map import fake_map


def _payload(*rules: str) -> dict[str, Any]:
    return {"files": {"CLAUDE.md": {"findings": [{"rule": r, "line": 1, "message": "m"} for r in rules]}}}


def _brief(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *rules: str) -> Path:
    file = tmp_path / "CLAUDE.md"
    file.write_text("# Project\n\nThe build uses a local cache.\n", encoding="utf-8")
    stand_in = fake_map()
    monkeypatch.setattr(
        remedy_brief, "run_pipeline_for_path", lambda path, full=False, **_k: (_payload(*rules), stand_in, 5.0)
    )
    location = {
        "order": 1, "element": "CLAUDE.md", "kind": "main", "loading": "session_start", "files": ["CLAUDE.md"],
        "importance": "gate_mover", "findings": [], "relations": [],
    }  # fmt: skip
    reply = remedy_brief.build_remedy_brief(
        RunContext(), location, tmp_path, preservation_contract="stand-in", models=no_models()
    )
    assert "error" not in reply
    return file


def _after(file: Path, tmp_path: Path, *rules: str) -> dict[str, Any]:
    stand_in = fake_map()
    anchors = PathAnchors(tmp_path, (tmp_path,))
    return with_preservation(_payload(*rules), file, stand_in, 5.0, anchors=anchors)["preservation"]
