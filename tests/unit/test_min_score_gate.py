"""Unit tests for action/min_score_gate.py — the Action's min-score gate.

An offline run has no score to gate. The gate used to check "content checks skipped" first, so an
`AILS_OFFLINE=1` run on a runner with no model failed the gate instead of skipping it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


_action_dir = Path(__file__).resolve().parents[2] / "action"
sys.path.insert(0, str(_action_dir))  # the gate imports parse_result from its own folder, as on a runner
try:
    _spec = importlib.util.spec_from_file_location("min_score_gate", _action_dir / "min_score_gate.py")
    assert _spec and _spec.loader
    min_score_gate = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(min_score_gate)
finally:
    sys.path.remove(str(_action_dir))

gate = min_score_gate.gate


def _env(**overrides: str) -> dict[str, str]:
    base = {"SCORE": "", "SERVER_STATUS": "ok", "SERVER_ERROR": "", "CONTENT_SKIPPED": "false", "INPUT_MIN_SCORE": "5"}
    return {**base, **overrides}
