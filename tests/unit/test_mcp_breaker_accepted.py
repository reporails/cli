"""A `validate(path=<file>)` the circuit breaker stops still answers `accepted` for a briefed file."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.mcp import remedy_brief, server
from tests.fake_models import no_models
from tests.fake_ruleset_map import fake_map

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]

_MAP = fake_map()


@pytest.fixture
def briefed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr("reporails_cli.core.platform.config.bootstrap.REPORAILS_HOME", home / ".reporails")
    root = tmp_path / "proj"
    root.mkdir()
    file = root / "CLAUDE.md"
    file.write_text("# Project\n\nThe build uses a local cache.\n", encoding="utf-8")
    server.validate_states.clear()
    monkeypatch.setattr(server, "unserved_or_model_not_ready_error", lambda _run: None)
    payload = {"files": {"CLAUDE.md": {"findings": []}}, "stats": {}}
    monkeypatch.setattr(remedy_brief, "run_pipeline_for_path", lambda *_a, **_k: (payload, _MAP, 5.0))
    location = {
        "order": 1, "element": "CLAUDE.md", "kind": "main", "loading": "session_start", "files": ["CLAUDE.md"],
        "importance": "gate_mover", "findings": [], "relations": [],
    }  # fmt: skip
    assert "error" not in remedy_brief.build_remedy_brief(
        RunContext(), location, root, preservation_contract="stand-in", models=no_models()
    )

    score = {"value": 5.0}

    async def fake_fresh(
        path: str, tokens: Any, scan_root: Path, state: Any, models: Any, *, run: Any
    ) -> tuple[dict, Any, float]:
        state.full_payload = payload
        state.scan_root = scan_root
        state.last_ruleset_map = _MAP
        state.last_score = score["value"]
        return payload, _MAP, score["value"]

    monkeypatch.setattr(server, "_fresh_validate_payload", fake_fresh)
    return file


def _validate(file: Path) -> dict[str, Any]:
    return asyncio.run(
        server._run_validate(str(file), False, None, file.parent, no_models(), run=RunContext(git_check_ignore()))
    )
