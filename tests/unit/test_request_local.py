"""Tests for the local findings shipped to the scoring server.

Rules that run client-side reach the server as one entry per reported finding — rule, file,
line (0 for a whole-file finding), severity and check id. These tests cover which findings are
sent, the keys on the wire, and which entries survive the per-request bound.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.policy.local_entries import local_entries


def _finding(rule: str, severity: str = "error", file: str = "a.md", line: int = 1, check: str = "") -> FindingItem:
    return FindingItem(file=file, line=line, severity=severity, rule=rule, message="m", check_id=check)


def _entries(findings: list[FindingItem], file_level: frozenset[str] = frozenset()) -> list[tuple]:
    return [
        (e.rule, e.file, e.line)
        for e in local_entries(findings, file_level, frozenset(f.rule for f in findings), lambda rel: f"/p/{rel}")
    ]


class TestLocalEntries:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_client_check_findings_are_left_out_of_the_request(self) -> None:
        findings = [
            _finding("CORE:E:0003", check="format"),
            _finding("CORE:E:0003", check="bold"),
            _finding("CORE:C:0058", check="packed"),
            _finding("CORE:C:0034", line=2),
        ]
        assert _entries(findings) == [("CORE:C:0058", "/p/a.md", 1), ("CORE:C:0034", "/p/a.md", 2)]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_each_finding_is_one_entry_in_order(self) -> None:
        findings = [
            _finding("CORE:C:0034", "error", file="a.md"),
            _finding("CORE:S:0007", "error", file="a.md", line=4),
            _finding("CORE:C:0034", "warning", file="a.md"),
            _finding("CORE:C:0042", "error", file="b.md"),
        ]
        assert _entries(findings) == [
            ("CORE:C:0034", "/p/a.md", 1),
            ("CORE:S:0007", "/p/a.md", 4),
            ("CORE:C:0034", "/p/a.md", 1),
            ("CORE:C:0042", "/p/b.md", 1),
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_a_whole_file_finding_is_sent_at_line_zero(self) -> None:
        """A requirement check reports line 1 for display; the request says it is the whole file."""
        finding = _finding("CORE:C:0034", "warning", check="CORE.C.0034.content_check")
        assert _entries([finding], frozenset({"CORE.C.0034.content_check"})) == [("CORE:C:0034", "/p/a.md", 0)]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_instruction_level_findings_are_sent(self) -> None:
        rules = ("CORE:E:0006", "CORE:S:0039", "CORE:E:0003", "CORE:C:0058", "CORE:C:0060")
        findings = [_finding(rule) for rule in rules]
        assert [e[0] for e in _entries(findings)] == list(rules)

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_a_label_the_registry_does_not_define_is_not_sent(self) -> None:
        findings = [_finding("CORE:E:0006"), _finding("memory_frontmatter")]
        entries = local_entries(findings, frozenset(), frozenset({"CORE:E:0006"}), lambda rel: f"/p/{rel}")
        assert [e.rule for e in entries] == ["CORE:E:0006"]
