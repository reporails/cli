"""Which instruction files a compaction restored, from the transcript rows it kept."""

from __future__ import annotations


import pytest

from reporails_cli.core.platform.dto.events import EventRecord, InstructionLoad

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


def _load(path: str, row: str, time: str) -> EventRecord:
    return EventRecord("claude", "instruction_load", "s", time, item=InstructionLoad(path, None, row))
