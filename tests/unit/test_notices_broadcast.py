"""The shared broadcast fixture: each case's delivered list decodes into the notices the client shows."""

from __future__ import annotations

import base64
import json
from pathlib import Path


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
