"""Unit tests for action/summary.py — GitHub Actions step summary generator."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


# Load summary.py as a module since action/ is not a package; the action runs it from its own
# directory, so that directory is on the import path.
_action_dir = Path(__file__).resolve().parents[2] / "action"
if str(_action_dir) not in sys.path:
    sys.path.insert(0, str(_action_dir))
_summary_path = _action_dir / "summary.py"
_spec = importlib.util.spec_from_file_location("summary", _summary_path)
assert _spec and _spec.loader
summary = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(summary)

generate_summary = summary.generate_summary
main = summary.main


# Helper: build a CombinedResult-style dict
def _result(
    files: dict | None = None,
    stats: dict | None = None,
    offline: bool = True,
    server_error: dict | None = None,
) -> dict:
    d = {
        "offline": offline,
        "files": files or {},
        "stats": stats or {"errors": 0, "warnings": 0},
    }
    if server_error is not None:
        d["server_error"] = server_error
    return d


def _file(findings: list[dict]) -> dict:
    return {"findings": findings, "count": len(findings)}


def _finding(severity: str = "warning", rule: str = "CORE:S:0001", line: int = 1, message: str = "msg") -> dict:
    return {"severity": severity, "rule": rule, "line": line, "message": message}


# ---------------------------------------------------------------------------
# generate_summary — header table
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# generate_summary — status line
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# generate_summary — findings table
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# generate_summary — server_error callout
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# main() — CLI entry point
# ---------------------------------------------------------------------------
