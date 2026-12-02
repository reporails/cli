"""`rewrite_accepted`: whether a rewritten file is kept, and the `accepted` field a file's `validate` reply carries."""

from __future__ import annotations


from reporails_cli.core.platform.contract.json_value import JsonObject


def _pres(ok: bool = True, before: float | None = 5.0, after: float | None = 5.0) -> JsonObject:
    return {"ok": ok, "score_before": before, "score_after": after}
