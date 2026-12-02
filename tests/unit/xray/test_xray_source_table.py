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
