"""Where the x-ray view puts loads, groups, calls and launches in the segments a compaction cuts an agent's context
into, and which loads it draws as one group."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.events import EventRecord
from reporails_cli.core.platform.dto.xray import Graph
from reporails_cli.core.platform.dto.xray_graph import XrayStation
from reporails_cli.core.platform.dto.xray_sources import ArtifactFile
from reporails_cli.core.xray.graph.agents import MAIN_ID
from tests.unit.xray.test_xray_graph import _file, _graph, load, reply

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


def _main_station(tmp_path: Path, records: list[EventRecord], files: list[ArtifactFile]) -> tuple[XrayStation, Graph]:
    graph = _graph(tmp_path, records, files)
    return next(item for item in graph.stations if item.node == MAIN_ID), graph


@pytest.mark.parametrize(("gap", "grouped"), [(6, True), (20, True), (30, True), (31, False)])
def test_loads_each_within_thirty_seconds_of_the_last_are_one_group_whatever_the_agents_span(
    gap: int, grouped: bool, tmp_path: Path
) -> None:
    claude = _file(tmp_path, "CLAUDE.md", 400)
    times = [1, 1 + gap, 1 + 2 * gap]
    records = [reply(0), *[load(t, claude) for t in times], reply(times[-1] + 1)]
    station, _ = _main_station(tmp_path, records, [claude])
    if grouped:
        (group,) = station.groups
        assert (group.count, group.hook, [f.source for f in group.files]) == (3, None, ["CLAUDE.md"])
        assert station.loads == ()
    else:
        assert station.groups == () and len(station.loads) == 3
