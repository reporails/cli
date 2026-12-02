"""A reply whose request Claude Code recorded is split by that request's measured sizes; one whose request is not
recorded keeps the estimated split and its remainder."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.events import EventRecord, HarnessEntry, RequestSize, TokenUsage
from reporails_cli.core.platform.dto.message_size import ImageTokens, MessageSize
from reporails_cli.core.platform.dto.xray_graph import XrayContextRow, XrayInContext
from reporails_cli.core.platform.dto.xray_own import XrayOwnItem
from tests.unit.xray.test_xray_composition import _files
from tests.unit.xray.test_xray_context_at import _at
from tests.unit.xray.test_xray_graph import _agent, _graph, _node, rec

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

NOT_RECORDED = "Estimated: no complete recorded request for this reply."


NO_IMAGES = ImageTokens()


def _size(
    request_id: str = "req",
    *,
    system_chars: int = 4000,
    tools_chars: int = 8000,
    tool_count: int = 12,
    unresolved: int = 0,
    images: ImageTokens = NO_IMAGES,
    result_images: ImageTokens = NO_IMAGES,
    unpriced_images: int = 0,
    high_resolution: bool | None = None,
    **parts: int,
) -> RequestSize:
    """A request of 4000 system characters, 8000 tool characters (12 tools) and 17200 characters in all."""
    text = {"user_text": 800, "assistant_text": 400, "tool_calls": 800, "tool_results": 3200, **parts}
    message = MessageSize(images=images, result_images=result_images, unpriced_images=unpriced_images, **text)
    return RequestSize(request_id, system_chars, tools_chars, tool_count, message, unresolved, (), high_resolution)


def _request(seconds: float, size: RequestSize, sub: str | None = None) -> EventRecord:
    return rec("api_request", seconds, sub, item=size)


def _answer(seconds: float, context: int, ref: str | None, sub: str | None = None) -> EventRecord:
    usage = TokenUsage(f"msg-{sub}-{seconds}", 1, 0, context - 1, request_ref=ref)
    return rec("assistant_usage", seconds, sub, usage=usage)


def _raw(root: Path, records: list[EventRecord], node: str = "main") -> XrayInContext:
    ic = _agent(_node(_graph(root, records, _files(root)), node)).in_context
    assert ic is not None
    return ic


def _context(root: Path, records: list[EventRecord], node: str = "main") -> XrayInContext:
    """The agent's context with the items of its own context listed as rows after the opening ones, so the sum of
    the rows is the total the group and the rows make up together."""
    ic = _raw(root, records, node)
    opening = [row for row in ic.rows if row.key in ("task", "source", "hooks")]
    own = [XrayContextRow(i.key, None, None, i.label, "", i.tokens_est, None, None, i.measure) for i in ic.own.rows]
    rest = [row for row in ic.rows if row not in opening]
    return replace(ic, rows=(*opening, *own, *rest))


def _items(root: Path, records: list[EventRecord]) -> dict[str, XrayOwnItem]:
    """The items of the main agent's own context by key."""
    return {item.key: item for item in _raw(root, records).own.rows}


def _by_key(ic: XrayInContext) -> dict[str, int]:
    return {row.key: row.tokens_est for row in ic.rows}


def _pending_peak(kind: str) -> list[EventRecord]:
    """A recorded reply, then a bigger newest reply (the peak) whose request is missing or unresolved."""
    newest = [_request(1.5, _size("u", unresolved=2))] if kind == "unresolved" else []
    return [_request(0.5, _size("a")), _answer(1, 17200, "a"), *newest, _answer(2, 20000, "u")]


def test_a_peak_is_never_sized_by_a_request_recorded_after_it(tmp_path: Path) -> None:
    later = _size("b", system_chars=1000, tools_chars=1000)
    records = [*_pending_peak("missing"), _request(2.5, later), _answer(3, 10000, "b")]
    ic = _at(tmp_path, records, 2.5)
    assert ic is not None and ic.total == 20000 and ic.request_id == "a"
    items = {item.key: item for item in ic.own.rows}
    assert items["system_prompt"].tokens_est == 4000


def _hook(seconds: float, chars: int) -> EventRecord:
    return rec("harness", seconds, item=HarnessEntry("hook_note", "h", None, chars, event="PreToolUse"))


def _unsized(seconds: float, label: str) -> EventRecord:
    return rec("harness", seconds, item=HarnessEntry("unsized", label, None, 0))


def _half(*extra: EventRecord, **parts: int) -> list[EventRecord]:
    """A request of scale 0.5: a reply of half as many tokens as the request has characters."""
    return [*extra, _request(0.5, _size(**parts)), _answer(1, (17200 + sum(parts.values())) // 2, "req")]
