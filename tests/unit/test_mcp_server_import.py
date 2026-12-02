"""Importing the MCP server module builds no model handle; the entry point builds it and hands it in."""

from __future__ import annotations

import asyncio

import pytest

from reporails_cli.interfaces.mcp import server
from tests.fake_models import no_models

_TOOLS = ["explain", "preflight", "prepare", "remedy_brief", "validate", "xray"]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_built_server_lists_the_tools() -> None:
    """The server built from a model handle serves exactly the tools the process always served."""
    built = server.build_server(no_models())
    assert sorted(t.name for t in asyncio.run(built.list_tools())) == _TOOLS
