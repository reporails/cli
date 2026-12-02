"""The source table answers "the source with this id" from its entries, whichever way the entries were set."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.xray_build import SourceTable
from reporails_cli.core.platform.dto.xray_sources import SourceEntry

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


def _entry(source_id: str, tokens: int) -> SourceEntry:
    return SourceEntry(source_id, "hook", source_id, None, tokens, None, False, None, None)


def _table(*entries: SourceEntry) -> SourceTable:
    return SourceTable(entries, Path(), RunContext().expand_user, {}, {})


def test_the_lookup_follows_entries_swapped_after_the_first_read() -> None:
    table = _table(_entry("a", 1), _entry("b", 2))
    assert table.get("a") == _entry("a", 1)
    settled = table.with_entries((_entry("a", 10), _entry("c", 3)))
    assert settled.get("a") == _entry("a", 10)
    assert settled.get("c") == _entry("c", 3)
    assert settled.get("b") is None
    assert dict(settled.by_id) == {entry.id: entry for entry in settled.entries}


def test_of_two_sources_sharing_an_id_the_first_of_the_listing_answers() -> None:
    table = _table(_entry("a", 1), _entry("a", 2))
    assert table.get("a") == _entry("a", 1)
