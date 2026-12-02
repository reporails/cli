"""What a source cost: the tokens it carried in each reply times that reply's own per-token rate, summed over every
agent and every reply."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.events import EventRecord, TokenUsage
from reporails_cli.core.platform.dto.xray import Graph
from tests.unit.xray.test_xray_graph import _file, _graph, launch, load, rec

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

OPUS = "claude-opus-4-8"  # list: input 5, 5m write 6.25, read 0.5 per million
SONNET = "claude-sonnet-5-5"  # list: input 2, 5m write 2.5, read 0.1 per million
CLAUDE_MD_TOKENS = 100  # a 400-character file


def _reply(seconds: float, model: str, sub: str | None = None, **counts: int) -> EventRecord:
    usage = TokenUsage(
        f"m-{sub}-{seconds}",
        counts.get("input", 0),
        counts.get("write", 0),
        counts.get("read", 0),
        model=model,
        output_tokens=50,
    )
    return rec("assistant_usage", seconds, sub, usage=usage)


def _session(root: Path, sonnet_model: str = SONNET) -> Graph:
    """CLAUDE.md loads into main and into subagent A; each agent replies three times."""
    claude = _file(root, "CLAUDE.md", 400)
    records = [
        load(0.1, claude),
        _reply(1, OPUS, input=1_000),
        _reply(2, OPUS, input=100, read=900),
        _reply(3, OPUS, input=100, read=9_900),
        launch(4, "A", None, "tuA"),
        load(4.1, claude, "A"),
        _reply(5, sonnet_model, "A", input=1_000),
        _reply(6, sonnet_model, "A", input=100, read=900),
        _reply(7, sonnet_model, "A", input=100, read=9_900),
    ]
    return _graph(root, records, [claude])


def _cost(graph: Graph, path: str) -> float | None:
    return next(source.cost_usd_est for source in graph.sources if source.path == path)
