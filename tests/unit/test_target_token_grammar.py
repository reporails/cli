"""Grammar coverage for target tokens (`classify_target_token`), shared by `ails check` and MCP `validate`.

A bare capability noun (`skills`) targets every instance; `capability:name`
(`skill:backlog`) targets one named instance; everything else is a path. A
leading Windows drive letter (`C:\\...`) must route to path, not be split as
`capability:name`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify.capability_paths import (
    classify_target_token as _classify_target_token,
)
from reporails_cli.core.platform.config.run_context import RunContext


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(
    "token, expected",
    [
        ("skills", ("capability", ("skills", ""))),
        ("agents", ("capability", ("agents", ""))),
        ("skill:backlog", ("capability", ("skills", "backlog"))),
    ],
    ids=["bare-plural-skills", "bare-plural-agents", "skill-by-name"],
)
def test_capability_tokens(token: str, expected: tuple, tmp_path: Path):
    assert _classify_target_token(RunContext(), token, "claude", tmp_path) == expected


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_bare_noun_needs_sniff_agent(tmp_path: Path):
    """Without a sniffed agent the vocabulary is unknown, so a bare noun is a path."""
    kind, _payload = _classify_target_token(RunContext(), "skills", "", tmp_path)
    assert kind == "path"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(
    "token", ["./CLAUDE.md", "README.md", "docs/guide.md"], ids=["dot-path", "bare-file", "subdir-path"]
)
def test_paths_stay_paths(token: str, tmp_path: Path):
    kind, _payload = _classify_target_token(RunContext(), token, "claude", tmp_path)
    assert kind == "path"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_windows_drive_letter_routes_to_path(tmp_path: Path):
    """A drive-letter token is not mis-split into `capability:name`."""
    kind, _payload = _classify_target_token(RunContext(), "C:\\Users\\x\\CLAUDE.md", "claude", tmp_path)
    assert kind == "path"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(
    "token, expected_path",
    [
        ("file:../shared/CLAUDE.md", "../shared/CLAUDE.md"),
        ("file:/home/x/CLAUDE.md", "/home/x/CLAUDE.md"),
        ("file:./CLAUDE.md", "./CLAUDE.md"),
    ],
    ids=["relative", "absolute", "dot-relative"],
)
def test_file_scheme_forces_path(token: str, expected_path: str, tmp_path: Path):
    """`file:<path>` resolves the remainder as a path instead of erroring as an
    unknown capability (was: `capability file is not declared`)."""
    kind, payload = _classify_target_token(RunContext(), token, "claude", tmp_path)
    assert kind == "path"
    assert payload == Path(expected_path).resolve()


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_file_scheme_overrides_capability_name(tmp_path: Path):
    """`file:` forces path even when the remainder collides with a capability noun."""
    kind, payload = _classify_target_token(RunContext(), "file:skills", "claude", tmp_path)
    assert kind == "path"
    assert payload == Path("skills").resolve()
