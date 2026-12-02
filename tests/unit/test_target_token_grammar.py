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
