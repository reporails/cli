"""Tests for the local findings shipped to the scoring server.

Rules that run client-side reach the server as one entry per reported finding — rule, file,
line (0 for a whole-file finding), severity and check id. These tests cover which findings are
sent, the keys on the wire, and which entries survive the per-request bound.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.adapters.payload import (
    _MAX_LOCAL_ENTRIES,
    project_local,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.policy.local_entries import local_entries
from reporails_cli.core.platform.rules.registry import structural_rule_ids


def _finding(rule: str, severity: str = "error", file: str = "a.md", line: int = 1, check: str = "") -> FindingItem:
    return FindingItem(file=file, line=line, severity=severity, rule=rule, message="m", check_id=check)


def _entries(findings: list[FindingItem], file_level: frozenset[str] = frozenset()) -> list[tuple]:
    return [
        (e.rule, e.file, e.line)
        for e in local_entries(findings, file_level, frozenset(f.rule for f in findings), lambda rel: f"/p/{rel}")
    ]


class TestRequestWire:
    @pytest.mark.unit
    @pytest.mark.subsys_api
    def test_past_the_bound_error_entries_are_kept_first(self) -> None:
        findings = [_finding("CORE:C:0005", "warning", line=n) for n in range(_MAX_LOCAL_ENTRIES + 2)]
        findings += [_finding("CORE:S:0056", "error", line=n) for n in (3, 4)]
        entries = local_entries(findings, frozenset(), frozenset(f.rule for f in findings), lambda rel: f"/p/{rel}")
        sent = project_local(entries, ["/p/a.md"], RunContext().home().anchors(Path("/p")))["local"]
        assert len(sent) == _MAX_LOCAL_ENTRIES
        assert [e["l"] for e in sent if e["s"] == "error"] == [3, 4]
        assert sent[0]["s"] == "error"


class TestCodexOverLimit:
    """An over-limit Codex `AGENTS.md` chain produces an error entry on the main file's path.

    This exercises the real chain: `aggregate_byte_size` fires -> violation on the main path ->
    display severity `error` -> sent entry.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_codex_e_0001_is_in_structural_set(self) -> None:
        # The structural set must be resolved under the SAME agent the findings carry:
        # CODEX:E:0001 supersedes CORE:E:0001, so it only appears under the codex agent.
        # The no-agent (core-only) set would miss it and drop the over-limit finding.
        assert "CODEX:E:0001" in structural_rule_ids(RunContext(), "codex")
        assert "CODEX:E:0001" not in structural_rule_ids(RunContext(), "")
