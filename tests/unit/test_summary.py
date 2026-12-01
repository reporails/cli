"""Unit tests for action/summary.py — GitHub Actions step summary generator."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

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


class TestHeaderTable:
    """Status/findings/files/mode header table."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_status_pass_no_findings(self):
        md = generate_summary(_result())
        assert "Pass" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_findings_count(self):
        md = generate_summary(
            _result(
                files={"CLAUDE.md": _file([_finding(), _finding()])},
                stats={"errors": 0, "warnings": 2},
            )
        )
        assert "**2**" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_file_count(self):
        md = generate_summary(
            _result(
                files={"CLAUDE.md": _file([_finding()]), "rules/foo.md": _file([_finding()])},
            )
        )
        assert "| Files | 2 |" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_offline_mode(self):
        md = generate_summary(_result(offline=True))
        assert "offline" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_online_mode(self):
        md = generate_summary(_result(offline=False))
        assert "online" in md


# ---------------------------------------------------------------------------
# generate_summary — status line
# ---------------------------------------------------------------------------


class TestStatus:
    """Status line derivation from findings."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_no_findings_pass(self):
        md = generate_summary(_result())
        assert "Pass" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_errors_fail(self):
        md = generate_summary(
            _result(
                files={"f.md": _file([_finding(severity="error")])},
                stats={"errors": 1, "warnings": 0},
            )
        )
        assert "Fail" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_warnings_only(self):
        md = generate_summary(
            _result(
                files={"f.md": _file([_finding(severity="warning")])},
                stats={"errors": 0, "warnings": 1},
            )
        )
        assert "Warnings" in md


# ---------------------------------------------------------------------------
# generate_summary — findings table
# ---------------------------------------------------------------------------


class TestFindingsTable:
    """Findings detail table rendering."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_row_rendered(self):
        md = generate_summary(
            _result(
                files={"CLAUDE.md": _file([_finding(rule="CORE:S:0001", message="Missing section")])},
            )
        )
        assert "### Findings" in md
        assert "`CORE:S:0001`" in md
        assert "CLAUDE.md" in md
        assert "Missing section" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_long_message_truncated(self):
        long_msg = "A" * 100
        md = generate_summary(
            _result(
                files={"f.md": _file([_finding(message=long_msg)])},
            )
        )
        assert "AAA..." in md
        assert "A" * 78 not in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_empty_findings_no_table(self):
        md = generate_summary(_result())
        assert "### Findings" not in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_severity_icons(self):
        findings = [_finding(severity=s) for s in ("error", "warning", "medium", "info")]
        md = generate_summary(
            _result(
                files={"f.md": _file(findings)},
            )
        )
        assert "\u274c" in md  # error
        assert "\u26a0\ufe0f" in md  # warning/medium
        assert "\U0001f535" in md  # info


# ---------------------------------------------------------------------------
# generate_summary — server_error callout
# ---------------------------------------------------------------------------


class TestServerErrorCallout:
    """A server rejection/timeout/network failure must be named in the summary —
    not just read as a silent `Mode | offline` row indistinguishable from a
    designed offline run."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_no_server_error_no_callout(self):
        md = generate_summary(_result())
        assert "Diagnostics server unavailable" not in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_designed_offline_run_prints_no_unavailable_callout(self):
        md = generate_summary(
            _result(
                server_error={
                    "status": None,
                    "error": "offline_requested",
                    "message": "Server analysis did not run (--offline): local checks only.",
                    "tier": "",
                    "retryable": False,
                }
            )
        )
        assert "Diagnostics server unavailable" not in md
        assert "| Mode | offline |" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_rejection_names_the_reason(self):
        md = generate_summary(
            _result(server_error={"status": 429, "error": "rate_limit_exceeded", "message": "x", "tier": "free"})
        )
        assert "Diagnostics server unavailable" in md
        assert "rate_limit_exceeded" in md
        assert "HTTP 429" in md

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_transport_failure_names_the_reason_with_no_status(self):
        md = generate_summary(_result(server_error={"status": None, "error": "network_error", "message": "x"}))
        assert "network_error" in md
        assert "HTTP None" not in md


# ---------------------------------------------------------------------------
# main() — CLI entry point
# ---------------------------------------------------------------------------


class TestMain:
    """main() reads from REPORAILS_RESULT env var."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_no_env_var(self, capsys, monkeypatch):
        monkeypatch.delenv("REPORAILS_RESULT", raising=False)
        main()
        out = capsys.readouterr().out
        assert "No results available" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_empty_env_var(self, capsys, monkeypatch):
        monkeypatch.setenv("REPORAILS_RESULT", "  ")
        main()
        out = capsys.readouterr().out
        assert "No results available" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_invalid_json(self, capsys, monkeypatch):
        monkeypatch.setenv("REPORAILS_RESULT", "not-json")
        main()
        out = capsys.readouterr().out
        assert "Failed to parse" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_valid_json(self, capsys, monkeypatch):
        import json

        payload = json.dumps(
            _result(
                files={"CLAUDE.md": _file([_finding()])},
                stats={"errors": 0, "warnings": 1},
            )
        )
        monkeypatch.setenv("REPORAILS_RESULT", payload)
        main()
        out = capsys.readouterr().out
        assert "Reporails Check" in out
        assert "Warnings" in out


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
@pytest.mark.parametrize(
    ("kind", "message"),
    [
        ("credential_not_sent", "Your key was not sent to the server."),
        ("server_refused", "The server refused this run: rate window used up."),
    ],
)
def test_refusal_line_is_a_failure_naming_kind_and_message(kind: str, message: str) -> None:
    """A result whose top level carries `error` is a refused run: failed, with the reason, never Pass."""
    md = generate_summary({"error": kind, "message": message})
    assert "Pass" not in md
    assert "Fail" in md
    assert kind in md
    assert message in md
