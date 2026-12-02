"""An agent type's source shows what its launches were sent with: the system prompt size of the first launch that
recorded a request and each tool with the launches that had it."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.events import EventRecord
from reporails_cli.core.platform.dto.xray_sources import XraySource
from tests.unit.xray.test_xray_composition import _files
from tests.unit.xray.test_xray_graph import _graph
from tests.unit.xray.test_xray_measured import _request, _size

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


def _type_source(root: Path, records: list[EventRecord]) -> XraySource:
    (source,) = [item for item in _graph(root, records, _files(root)).sources if item.agent_type == "general-purpose"]
    return source


def _shaped(sub: str, seconds: float, system: int, tools: tuple[str, ...]) -> EventRecord:
    return _request(seconds, replace(_size(f"req-{sub}", system_chars=system), tool_names=tools), sub)
