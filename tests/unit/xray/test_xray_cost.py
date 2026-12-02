"""List-price cost of replies and agents: each token class at its rate, assumptions counted, unknown models named."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.events import EventRecord, TokenUsage
from reporails_cli.core.platform.dto.xray_build import SourceTable

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

NO_SOURCES = SourceTable((), Path(), RunContext().expand_user, {}, {})
T0 = datetime(2026, 11, 1, 10, 0, 0, tzinfo=UTC)


def _usage(model: str | None, **counts: int | None) -> TokenUsage:
    fields: dict[str, int | None] = {
        "input_tokens": 0,
        "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 0,
        **counts,
    }
    return TokenUsage(
        "m",
        fields["input_tokens"] or 0,
        fields["cache_creation_input_tokens"] or 0,
        fields["cache_read_input_tokens"] or 0,
        model=model,
        output_tokens=fields.get("output_tokens"),
        cache_write_5m_tokens=fields.get("cache_write_5m_tokens"),
        cache_write_1h_tokens=fields.get("cache_write_1h_tokens"),
    )


def _record(usage: TokenUsage, seconds: float) -> EventRecord:
    when = (T0 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")
    return EventRecord(agent="claude", event="assistant_usage", session_id="s", time=when, usage=usage)
