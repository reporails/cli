"""Unit tests for action/parse_result.py — GitHub Actions output parser.

`--format json` carried `offline: true` with no reason
for a server rejection, timeout, or network failure, so the Action's `min-score`
gate silently skipped instead of failing loud, and the run read as a clean pass.
These tests demonstrate the fix at the seam that consumes the JSON: feed a
`server_error`-carrying payload and assert the eval-safe `_RESULT`/`_SERVER_REASON`
lines this module now emits; feed a normal payload and assert they read as `ok`/empty.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import ClassVar


# Load parse_result.py as a module since action/ is not a package.
_parse_result_path = Path(__file__).resolve().parents[2] / "action" / "parse_result.py"
_spec = importlib.util.spec_from_file_location("parse_result", _parse_result_path)
assert _spec and _spec.loader
parse_result = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(parse_result)

main = parse_result.main
_server_error_token = parse_result._server_error_token


def _run_main(capsys, monkeypatch, payload: dict) -> dict[str, str]:
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(json.dumps(payload)))
    main()
    out = capsys.readouterr().out
    return dict(line.split("=", 1) for line in out.strip().splitlines())


class TestOfflineRequested:
    _OFFLINE_ERROR: ClassVar[dict[str, object]] = {
        "status": None,
        "error": "offline_requested",
        "message": "Server analysis did not run (--offline): local checks only.",
        "tier": "",
        "retryable": False,
    }
