"""Grammar coverage for target tokens (`classify_target_token`), shared by `ails check` and MCP `validate`.

A bare capability noun (`skills`) targets every instance; `capability:name`
(`skill:backlog`) targets one named instance; everything else is a path. A
leading Windows drive letter (`C:\\...`) must route to path, not be split as
`capability:name`.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.classify.capability_paths import (
    looks_like_windows_path as _looks_like_windows_path,
)
from reporails_cli.interfaces.cli.check_support import _check_timeout_ceiling


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(
    "token, is_win",
    [
        ("C:\\Users\\x\\CLAUDE.md", True),
        ("C:/Users/x/CLAUDE.md", True),
        ("C:", True),
        ("skill:backlog", False),
        ("agents", False),
    ],
    ids=["drive-backslash", "drive-forward", "drive-bare", "capability-name", "bare-noun"],
)
def test_windows_drive_letter_guard(token: str, is_win: bool):
    assert _looks_like_windows_path(token) is is_win


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_check_timeout_ceiling_default_and_overrides(monkeypatch):
    assert _check_timeout_ceiling() == 600
    monkeypatch.setenv("AILS_CHECK_TIMEOUT_S", "30")
    assert _check_timeout_ceiling() == 30
    monkeypatch.setenv("AILS_CHECK_TIMEOUT_S", "0")  # disabled
    assert _check_timeout_ceiling() == 0
    monkeypatch.setenv("AILS_CHECK_TIMEOUT_S", "not-a-number")  # falls back to default
    assert _check_timeout_ceiling() == 600
