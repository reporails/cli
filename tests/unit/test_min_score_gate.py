"""Unit tests for action/min_score_gate.py — the Action's min-score gate.

An offline run has no score to gate. The gate used to check "content checks skipped" first, so an
`AILS_OFFLINE=1` run on a runner with no model failed the gate instead of skipping it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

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


class TestMinScoreGate:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize("content_skipped", ["false", "true"])
    def test_an_offline_run_skips_with_the_offline_warning(self, content_skipped: str) -> None:
        """Offline blocks the model download too, so offline plus skipped content is the usual first run."""
        code, line = gate(_env(SERVER_STATUS="offline", CONTENT_SKIPPED=content_skipped))
        assert code == 0
        assert line.startswith("::warning::") and "(offline run)" in line

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_skipped_content_checks_fail_the_gate(self) -> None:
        code, line = gate(_env(SCORE="9.0", CONTENT_SKIPPED="true"))
        assert code == 1
        assert line.startswith("::error::") and "content checks were skipped" in line

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_no_score_from_an_unavailable_server_fails_naming_the_reason(self) -> None:
        code, line = gate(_env(**{"SERVER_STATUS": "server-unavailable", "SERVER_ERROR": "malformed_response"}))
        assert code == 1
        assert "(malformed_response)" in line

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_any_other_empty_score_skips_without_the_offline_wording(self) -> None:
        code, line = gate(_env())
        assert code == 0
        assert line.startswith("::warning::") and "offline" not in line

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize(("score", "code"), [("4.9", 1), ("5.0", 0), ("8.2", 0)])
    def test_a_score_is_compared_with_the_threshold(self, score: str, code: int) -> None:
        assert gate(_env(SCORE=score))[0] == code
