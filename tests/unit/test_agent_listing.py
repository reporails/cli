"""`single_file_set` covers a named file under the spelling the run's agents list it under."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from reporails_cli.core.discovery.agents import detect_agents
from reporails_cli.core.pipeline.agent_listing import listed_spelling, single_file_set
from reporails_cli.core.platform.config.run_context import RunContext


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
def test_a_named_link_is_covered_as_the_file_the_run_keeps(tmp_path: Path) -> None:
    """`api-copy.md -> api.md`: discovery keeps `api.md`, so the run on the named link covers `api.md`."""
    rules = tmp_path / ".claude" / "rules"
    rules.mkdir(parents=True)
    (rules / "api.md").write_text("# API rules\n\nUse `httpx` for every outbound call.\n")
    (rules / "api-copy.md").symlink_to("api.md")
    (tmp_path / "CLAUDE.md").write_text("# Project\n\nRun `uv run pytest` before every commit.\n")

    run = RunContext()
    link = rules / "api-copy.md"
    agents = detect_agents(run, tmp_path)

    covered = single_file_set(run, link, listed_spelling(run, link, tmp_path), agents, tmp_path)

    assert covered == [rules / "api.md"]
