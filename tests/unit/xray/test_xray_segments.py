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
from tests.unit.xray.test_xray_graph import _graph

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


def _main_station(tmp_path: Path, records: list[EventRecord], files: list[ArtifactFile]) -> tuple[XrayStation, Graph]:
    graph = _graph(tmp_path, records, files)
    return next(item for item in graph.stations if item.node == MAIN_ID), graph
