"""List-price cost of replies and agents: each token class at its rate, assumptions counted, unknown models named."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.events import EventRecord, TokenUsage
from reporails_cli.core.platform.dto.xray_build import SourceTable
from reporails_cli.core.xray.cost import agent_cost, load_price_list, reply_cost

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_xray,
    pytest.mark.module("src/reporails_cli/core/xray/cost.py"),
]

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


def test_an_unknown_model_has_no_cost_and_is_named() -> None:
    prices = load_price_list().models
    mystery = _usage("claude-mystery-9", input_tokens=1_000, output_tokens=1)
    assert reply_cost(mystery, prices) is None
    known = _usage("claude-sonnet-5-5", input_tokens=1_000_000, output_tokens=0)
    found = agent_cost(
        [_record(mystery, 0), _record(known, 10), _record(mystery, 20)], prices, T0.timestamp(), (), NO_SOURCES
    )
    assert (found.turns, found.unpriced, found.unpriced_models) == (3, 2, ("claude-mystery-9",))
    assert found.total_usd == pytest.approx(2.0)
    nothing = agent_cost([_record(mystery, 0)], prices, T0.timestamp(), (), NO_SOURCES)
    assert (nothing.total_usd, nothing.peak_turn_usd, nothing.peak_turn_t) == (None, None, None)


def test_a_malformed_price_list_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    broken = tmp_path / "claude.yml"
    broken.write_text(
        "name: x\nas_of: '2026-11-02'\nsource: s\nunit: u\nmodels:\n  - ids: [claude-a]\n    input: cheap\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("reporails_cli.core.xray.cost.get_prices_path", lambda agent: broken)
    load_price_list.cache_clear()
    try:
        with pytest.raises(ValueError, match=r"models\[0\]\.input"):
            load_price_list()
    finally:
        monkeypatch.undo()
        load_price_list.cache_clear()
    assert load_price_list().info.name == "Claude API list prices"
