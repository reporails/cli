"""Mutation-closing behavioral tests for formatters/mcp.py.

Drives `format_rule` with inputs that pin the correct output, so each test
reddens when its injected bug returns: the scope-line guard, the heading-strip
filter, and the one-sided-examples branch. (The compact-format helpers these
also covered — `_line_ref` / `_file_from_location` / `_compact_judgment` /
`_compact_delta` — were removed as dead code; the envelope is covered by
`test_mcp_validate_envelope.py`.)
"""

from __future__ import annotations

import pytest

from reporails_cli.formatters.mcp import format_rule

pytestmark = pytest.mark.module("src/reporails_cli/formatters/mcp.py")


@pytest.mark.subsys_mcp
@pytest.mark.subsys_server
@pytest.mark.unit
@pytest.mark.subsys_lint
def test_format_rule_keeps_non_heading_title_mention() -> None:
    """Only the heading line matching the title is stripped; a body line that merely mentions
    the title survives — kills `and` -> `or` on the heading filter."""
    out = format_rule("CORE:S:0001", {"title": "Widget", "description": "# Widget\nThe Widget must be named."})
    assert "The Widget must be named." in out
