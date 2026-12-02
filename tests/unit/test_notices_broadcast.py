"""The shared broadcast fixture: each case's delivered list decodes into the notices the client shows."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.adapters.notices_wire import notices_from_header
from reporails_cli.core.platform.dto.diagnostics import Notice

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "notices_broadcast.json"
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def _header(entries: list[dict]) -> str:
    return base64.urlsafe_b64encode(json.dumps(entries).encode("utf-8")).decode("ascii").rstrip("=")


def _expected(entry: dict) -> Notice:
    return Notice(
        id=entry["id"],
        level=entry["level"],
        text=entry["text"],
        url=entry.get("url", ""),
        kind="promo" if entry.get("kind") == "promo" else "notice",
    )


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize("case", CASES, ids=[f"{c['caller']}-{c['date']}" for c in CASES])
def test_delivered_entries_decode_to_matching_notices(case: dict) -> None:
    got = notices_from_header(_header(case["delivered"]))
    assert got == tuple(_expected(e) for e in case["delivered"])
