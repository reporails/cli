"""An agent type's source shows what its launches were sent with: the system prompt size of the first launch that
recorded a request and each tool with the launches that had it."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.events import EventRecord
from reporails_cli.core.platform.dto.xray_sources import AgentLaunch, XraySource
from tests.unit.xray.test_xray_composition import _files
from tests.unit.xray.test_xray_graph import _graph, launch
from tests.unit.xray.test_xray_measured import _request, _size

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


def _type_source(root: Path, records: list[EventRecord]) -> XraySource:
    (source,) = [item for item in _graph(root, records, _files(root)).sources if item.agent_type == "general-purpose"]
    return source


def _shaped(sub: str, seconds: float, system: int, tools: tuple[str, ...]) -> EventRecord:
    return _request(seconds, replace(_size(f"req-{sub}", system_chars=system), tool_names=tools), sub)


def test_a_second_request_of_a_launch_does_not_count_its_tools_again(tmp_path: Path) -> None:
    records = [
        launch(1, "A", None, "tuA"),
        _shaped("A", 1.5, 400, ("Read",)),
        _shaped("A", 1.6, 400, ("Read", "Edit")),
    ]
    assert (_type_source(tmp_path, records).launch or AgentLaunch(())).tools == (("Read", 1),)


def test_launch_settings_group_values_that_differ_and_say_agreement_once() -> None:
    from reporails_cli.core.platform.dto.events import RequestConfig, RequestSize, SubagentMeta
    from reporails_cli.core.platform.dto.message_size import MessageSize
    from reporails_cli.core.xray.graph.shapes import launched_with

    def meta(model: str | None, background: bool, defaults: bool | None = None) -> SubagentMeta:
        return SubagentMeta(None, None, None, 1, None, False, background, model, defaults)

    def request(model: str) -> RequestSize:
        return RequestSize("r", 4, 4, 1, MessageSize(), 0, ("Read",), None, RequestConfig(model, 100, None, "low"))

    metas = {"a": meta("sonnet", True, True), "b": meta(None, True), "c": meta(None, True)}
    first = {key: request("claude-x") for key in metas}
    launch = launched_with(["a", "b", "c"], first, metas)
    assert launch is not None
    assert dict(launch.settings) == {
        "Model asked for": "default · 2 launches; sonnet · 1 launch",
        "Model in requests": "claude-x",
        "Launched with defaults": "not recorded · 2 launches; yes · 1 launch",
        "Background": "yes",
        "Effort": "low",
        "Max tokens": "100",
    }
