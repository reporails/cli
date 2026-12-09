"""The validate circuit-breaker key: one path under two project folders keeps two states."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.interfaces.mcp.validate_state import state_key

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_server,
    pytest.mark.module("src/reporails_cli/interfaces/mcp/validate_state.py"),
]


@pytest.mark.subsys_mcp
@pytest.mark.subsys_plugin_ux
def test_targets_still_split_the_state(tmp_path: Path) -> None:
    assert state_key(str(tmp_path), tmp_path, ()) != state_key(str(tmp_path), tmp_path, ("skills",))
