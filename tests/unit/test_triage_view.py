"""Unit tests for formatters/text/triage_view.py — collapse-the-tail rendering."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.formatters.text import triage_view
from reporails_cli.formatters.triage import classify_regime
from tests.fake_surfaces import namer

# The grade a paid reply carries for these rules in the fixtures below; any other rule is ungraded.
_REPLY_GRADES = {
    "CORE:C:0042": "gate_mover",
    "CORE:C:0037": "cosmetic",
    "CORE:C:0058": "conditional",
    "CORE:C:0060": "conditional",
    "CORE:E:0004": "conditional",
    "CORE:E:0003": "cosmetic",
}


def _finding(
    rule: str,
    severity: str,
    message: str,
    line: int = 5,
    fix: str = "",
    pi: int | None = None,
    impact_tier: str | None = None,
    partner_file: str | None = None,
    overlap_pct: int | None = None,
    check_id: str = "",
) -> FindingItem:
    tier = _REPLY_GRADES.get(rule, "") if impact_tier is None else impact_tier
    return FindingItem(
        file="CLAUDE.md",
        line=line,
        severity=severity,
        rule=rule,
        message=message,
        fix=fix,
        pi=pi,
        impact_tier=tier,
        partner_file=partner_file,
        overlap_pct=overlap_pct,
        source="client_check" if check_id else "server",
        check_id=check_id,
    )


_ROOT = Path("/nonexistent-project-root")
_HOME = Path("/nonexistent-home")


def _render(monkeypatch: pytest.MonkeyPatch, findings: list[FindingItem], regime, verbose: bool = False) -> str:
    lines: list[str] = []
    monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
    sev_icons = {"error": "X", "warning": "!", "info": "i"}
    triage_view.print_file_card(
        "CLAUDE.md",
        findings,
        triage_view.CardContext(
            sev_icons=sev_icons,
            verbose=verbose,
            anchors=RunContext().home().anchors(_ROOT),
            run=RunContext(),
            surface_tables=agent_surface_tables(RunContext()),
        ),
        regime,
    )
    return "\n".join(lines)


class TestClientCheckRuleIds:
    """A client check renders under its rule ID and is counted under its own kind."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_format_and_bold_checks_are_counted_apart_from_the_server_rule(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        findings = [
            _finding("CORE:E:0003", "warning", "", line=2, check_id="format"),
            _finding("CORE:E:0003", "warning", "", line=3, check_id="format"),
            _finding("CORE:E:0003", "info", "", line=4, check_id="bold"),
            _finding("CORE:E:0003", "warning", "", line=5),
        ]
        out = _render(monkeypatch, findings, None)
        assert "2 unformatted" in out
        assert "1 bold" in out
        assert "1 bold issues" in out


class TestHeadingCount:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_heading_findings_count_as_one_row(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Each heading carrying an instruction is a finding; the card shows one
        # "heading as instruction" count, not one row per heading.
        findings = [
            _finding("CORE:S:0039", "warning", 'Instruction in heading: "A"', line=3),
            _finding("CORE:S:0039", "warning", 'Instruction in heading: "B"', line=9),
            _finding("CORE:S:0039", "warning", 'Instruction in heading: "C"', line=12),
        ]
        out = _render(monkeypatch, findings, None)
        assert out.count("heading as instruction") == 1
        assert "3 heading as instruction" in out


class TestMergedContentCheckCounts:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_a_merged_content_check_counts_as_heading_and_a_client_format_as_unformatted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        heading = FindingItem(
            file="CLAUDE.md",
            line=3,
            severity="warning",
            rule="CORE:S:0039",
            message='Instruction in heading: "A"',
            source="client_check",
            check_id="CORE.S.0039.content_check",
        )
        out = _render(monkeypatch, [heading, _finding("CORE:E:0003", "warning", "", line=5, check_id="format")], None)
        assert "1 heading as instruction" in out
        assert "1 unformatted" in out


class TestPackedSentenceRow:
    PACKED = "CORE:C:0058"

    def _findings(self) -> list[FindingItem]:
        return [
            _finding(self.PACKED, "warning", "This sentence holds 3 instructions", line=7),
            _finding("CORE:E:0004", "warning", "Soft wording", line=7, pi=1),
            _finding("CORE:C:0042", "warning", "Vague instruction", line=7, pi=2),
            _finding("CORE:C:0037", "warning", "Static before dynamic", line=9),
        ]

    def _two_packed(self) -> list[FindingItem]:
        return [
            _finding(self.PACKED, "warning", "First packed sentence", line=7, pi=1),
            _finding(self.PACKED, "warning", "Second packed sentence", line=7, pi=2),
            _finding("CORE:E:0004", "warning", "Soft wording", line=7, pi=1),
            _finding("CORE:C:0042", "warning", "Vague instruction", line=7, pi=2),
        ]


class TestFileLevelOverlap:
    def _card(self, monkeypatch, findings, verbose, tmp_path, rmap=None, path="CLAUDE.md"):
        lines: list[str] = []
        monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
        triage_view.print_file_card(
            path,
            findings,
            triage_view.CardContext(
                sev_icons={"warning": "!"},
                verbose=verbose,
                anchors=RunContext().home().anchors(tmp_path),
                element_of=namer(rmap, tmp_path, _HOME) if rmap is not None else None,
                run=RunContext(),
                surface_tables=agent_surface_tables(RunContext()),
            ),
            classify_regime({"triage_tier": "partial"}),
        )
        return lines

    @staticmethod
    def _skill_map(tmp_path, *folders, files=("SKILL.md",)):
        from types import SimpleNamespace

        recs = tuple(
            SimpleNamespace(
                path=(tmp_path / f / n).as_posix(), type="skills", skill=(tmp_path / f).as_posix(), agent="claude"
            )
            for f in folders
            for n in files
        )
        return SimpleNamespace(files=recs, atoms=())


class TestProDiagnosticsCount:
    @staticmethod
    def _hint(count: int, errors: int):
        from types import SimpleNamespace

        return SimpleNamespace(count=count, error_count=errors, severity="error", diagnostic_type="CORE:C:0044")
