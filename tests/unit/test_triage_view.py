"""Unit tests for formatters/text/triage_view.py — collapse-the-tail rendering."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.dto.run import PathAnchors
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


class TestCollapseTail:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_over_capacity_collapses_ungraded_and_cosmetic_tail(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Graded findings stay; cosmetic and ungraded warnings collapse to one row."""
        regime = classify_regime({"triage_tier": "partial"})
        findings = [
            _finding("CORE:S:0024", "error", "Unresolved imports: main"),
            _finding("CORE:C:0042", "warning", "Vague instruction"),
            _finding("CORE:C:0060", "warning", "Broad scope"),
            _finding("CORE:C:0037", "warning", "Static before dynamic"),
            _finding("CORE:S:0010", "warning", "File count outside bounds"),
            *[_finding("CORE:E:0003", "warning", "unformatted", line=i, check_id="format") for i in range(10, 22)],
        ]
        out = _render(monkeypatch, findings, regime)
        assert "Unresolved imports: main" in out
        assert "Vague instruction" in out
        assert "Broad scope" in out
        assert "Static before dynamic" not in out
        assert "File count outside bounds" not in out
        assert "+14 more" in out
        assert "-v to list" in out
        assert "unformatted" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_ungraded_warning_is_never_promoted_but_ungraded_error_shows(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "open"})
        findings = [
            _finding("CORE:C:0042", "warning", "Vague instruction"),
            _finding("CORE:S:0010", "warning", "File count outside bounds"),
            _finding("CORE:S:0024", "error", "Unresolved imports: main"),
        ]
        out = _render(monkeypatch, findings, regime)
        assert "Unresolved imports: main" in out
        assert "File count outside bounds" not in out
        assert "+1 more" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize("token", ["partial", "open"])
    def test_file_without_a_graded_finding_renders_the_neutral_body(
        self, monkeypatch: pytest.MonkeyPatch, token: str
    ) -> None:
        regime = classify_regime({"triage_tier": token})
        findings = [
            _finding("CORE:S:0024", "error", "Unresolved imports: main"),
            _finding("CORE:S:0010", "warning", "File count outside bounds"),
        ]
        out = _render(monkeypatch, findings, regime)
        assert "Unresolved imports: main" in out
        assert "File count outside bounds" in out
        assert "more · -v to list" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_verbose_restores_full_per_line_view(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        findings = [
            _finding("CORE:S:0024", "error", "Unresolved imports: main"),
            *[_finding("CORE:E:0003", "warning", "unformatted", line=i, check_id="format") for i in range(10, 22)],
        ]
        out = _render(monkeypatch, findings, regime, verbose=True)
        assert "+12 more" not in out
        assert "unformatted" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_low_confidence_regime_falls_back_to_neutral_view(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A marginal regime degrades to today's neutral view — no collapse row asserted."""
        regime = classify_regime({"triage_tier": "neutral"})
        assert regime is not None and regime.confident is False
        findings = [
            _finding("CORE:S:0024", "error", "Unresolved imports: main"),
            *[_finding("CORE:E:0003", "warning", "unformatted", line=i, check_id="format") for i in range(10, 22)],
        ]
        out = _render(monkeypatch, findings, regime)
        assert "more · -v to list" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_offline_no_regime_renders_neutral_view(self, monkeypatch: pytest.MonkeyPatch) -> None:
        findings = [_finding("CORE:S:0024", "error", "Unresolved imports: main")]
        out = _render(monkeypatch, findings, None)
        assert "Unresolved imports: main" in out
        assert "more · -v to list" not in out


class TestNoRemedyInTerminal:
    """The terminal lists findings, never their fix text — remedies reach the coding agent through MCP."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_shown_finding_renders_without_its_fix(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        findings = [_finding("CORE:C:0042", "warning", "Vague instruction", fix="FIX-TEXT-MUST-NOT-RENDER")]
        out = _render(monkeypatch, findings, regime)
        assert "Vague instruction" in out
        assert "FIX-TEXT-MUST-NOT-RENDER" not in out
        assert "→" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_neutral_path_renders_without_its_fix(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # regime=None → neutral/structural path.
        findings = [_finding("CORE:S:0024", "error", "Unresolved imports: main", fix="FIX-TEXT-MUST-NOT-RENDER")]
        out = _render(monkeypatch, findings, None)
        assert "Unresolved imports: main" in out
        assert "FIX-TEXT-MUST-NOT-RENDER" not in out
        assert "→" not in out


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

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_triaged_render_shows_canonical_id_not_label(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        findings = [_finding("CORE:C:0060", "warning", "Broad scope")]
        out = _render(monkeypatch, findings, regime)
        assert "CORE:C:0060" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_rule_docs_url_maps_agent_and_slug(self) -> None:
        from reporails_cli.formatters.text.rule_meta import rule_docs_url

        assert rule_docs_url(RunContext(), "CORE:E:0003") == "https://reporails.com/rules/core/formatting-regime"
        assert (
            rule_docs_url(RunContext(), "CODEX:E:0001")
            == "https://reporails.com/rules/codex/agents-md-within-size-limit"
        )
        # Bare labels / non-canonical tokens do not resolve to a docs page.
        assert rule_docs_url(RunContext(), "general") is None

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_triaged_render_hyperlinks_the_rule_id(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        out = _render(monkeypatch, [_finding("CORE:C:0042", "warning", "Vague instruction")], regime)
        assert "[link=https://reporails.com/rules/core/specificity-gap]CORE:C:0042[/link]" in out


class TestGeneralizedRowDropsInstanceCounts:
    """A grouped row stands for several lines, so one line's word count must not label it."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_word_count_is_stripped(self) -> None:
        msg = "Too brief (6 words) — not enough detail for the model to act on."
        assert triage_view._generalize_message(msg, "CORE:E:0004") == "Too brief"

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_singular_word_count_is_stripped(self) -> None:
        assert triage_view._generalize_message("Too brief (1 word) — x", "CORE:E:0004") == "Too brief"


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

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_triaged_view_nests_a_packed_line_s_findings_under_its_row(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        out = _render(monkeypatch, self._findings(), regime).splitlines()
        head = next(i for i, ln in enumerate(out) if self.PACKED in ln)
        assert "L7 " in out[head] and "This sentence holds 3 instructions" in out[head]
        nested = out[head + 1 : head + 3]
        assert {"CORE:E:0004", "CORE:C:0042"} == {r for ln in nested for r in ("CORE:E:0004", "CORE:C:0042") if r in ln}
        indent = out[head].index("!")
        assert all(ln.index("!") > indent for ln in nested)
        assert not any("CORE:C:0037" in ln for ln in out)
        assert any("+1 more" in ln for ln in out)

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_verbose_view_nests_a_packed_line_s_findings_under_its_row(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        out = _render(monkeypatch, self._findings(), regime, verbose=True).splitlines()
        head = next(i for i, ln in enumerate(out) if self.PACKED in ln)
        nested = out[head + 1 : head + 3]
        assert {"CORE:E:0004", "CORE:C:0042"} == {r for ln in nested for r in ("CORE:E:0004", "CORE:C:0042") if r in ln}
        assert all(ln.index("!") > out[head].index("L7") for ln in nested)
        assert sum("CORE:" in ln for ln in out) == 4
        assert sum(self.PACKED in ln for ln in out) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_a_line_without_a_packed_finding_renders_flat(self, monkeypatch: pytest.MonkeyPatch) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        findings = [f for f in self._findings() if f.rule != self.PACKED]
        out = _render(monkeypatch, findings, regime).splitlines()
        marks = {ln.index("!") for ln in out if "CORE:" in ln}
        assert len(marks) == 1 and len([ln for ln in out if "CORE:" in ln]) == 2

    def _two_packed(self) -> list[FindingItem]:
        return [
            _finding(self.PACKED, "warning", "First packed sentence", line=7, pi=1),
            _finding(self.PACKED, "warning", "Second packed sentence", line=7, pi=2),
            _finding("CORE:E:0004", "warning", "Soft wording", line=7, pi=1),
            _finding("CORE:C:0042", "warning", "Vague instruction", line=7, pi=2),
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize("verbose", [False, True])
    def test_two_packed_sentences_on_a_line_print_each_finding_once_under_the_first(
        self, monkeypatch: pytest.MonkeyPatch, verbose: bool
    ) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        out = _render(monkeypatch, self._two_packed(), regime, verbose=verbose).splitlines()
        assert sum("CORE:E:0004" in ln for ln in out) == 1
        assert sum("CORE:C:0042" in ln for ln in out) == 1
        first = next(i for i, ln in enumerate(out) if "First packed sentence" in ln)
        second = next(i for i, ln in enumerate(out) if "Second packed sentence" in ln)
        assert first < second
        between = out[first + 1 : second]
        assert len(between) == 2 and all("CORE:" in ln for ln in between)
        assert not any("CORE:" in ln for ln in out[second + 1 :])
        assert "L7 " in out[second]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize("verbose", [False, True])
    def test_a_finding_not_about_an_instruction_stays_out_of_the_packed_row(
        self, monkeypatch: pytest.MonkeyPatch, verbose: bool
    ) -> None:
        regime = classify_regime({"triage_tier": "partial"})
        findings = [
            *self._findings()[:3],
            _finding("CORE:S:0056", "error", "Broken link - docs/missing.md does not exist.", line=7),
        ]
        out = _render(monkeypatch, findings, regime, verbose=verbose).splitlines()
        head = next(i for i, ln in enumerate(out) if self.PACKED in ln)
        link = next(i for i, ln in enumerate(out) if "CORE:S:0056" in ln)
        nested = next(ln for ln in out[head + 1 :] if "CORE:E:0004" in ln)
        assert out[link].index("X") < nested.index("!")
        assert sum("CORE:S:0056" in ln for ln in out) == 1


class TestDocumentationConventions:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_conventions_collapse_to_one_counted_line(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Findings that only name a missing convention fold into one counted line under the card."""
        findings = [_finding("CORE:S:0024", "error", "Unresolved imports: main")] + [
            FindingItem(
                file="CLAUDE.md",
                line=1,
                severity="warning",
                rule=f"CORE:C:{i:04d}",
                message="Missing topic",
                convention=True,
            )
            for i in range(3)
        ]
        out = _render(monkeypatch, findings, None)
        assert "Unresolved imports: main" in out
        assert "Missing topic" not in out
        assert "3 documentation conventions not present · -v to list" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_verbose_lists_conventions_as_findings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        findings = [
            FindingItem(
                file="CLAUDE.md",
                line=1,
                severity="warning",
                rule="CORE:C:0005",
                message="Missing topic",
                convention=True,
            )
        ]
        out = _render(monkeypatch, findings, None, verbose=True)
        assert "Missing topic" in out
        assert "documentation convention" not in out


class TestFileLevelOverlap:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_verbose_file_pair_overlap_renders_at_file_level_not_under_its_line(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        findings = [
            _finding("CORE:C:0044", "warning", "Overlap", line=11, partner_file="AGENTS.md", overlap_pct=62),
            _finding("CORE:C:0042", "warning", "Vague instruction", line=11),
        ]
        out = _render(monkeypatch, findings, classify_regime({}), verbose=True)
        overlap_row = next(r for r in out.splitlines() if "overlaps 62% with AGENTS.md" in r)
        vague_row = next(r for r in out.splitlines() if "Vague instruction" in r)
        assert "L11" not in overlap_row
        assert "CORE:C:0044" in overlap_row
        assert "L11" in vague_row
        # right under the file header: before the line-anchored finding
        assert out.index("overlaps 62% with AGENTS.md") < out.index("Vague instruction")

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_overlap_rows_name_the_partner_element_and_order_by_percentage(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        from dataclasses import dataclass

        @dataclass
        class Rec:
            path: str
            type: str = "skills"
            skill: str = ""
            agent: str = "claude"

        @dataclass
        class Map:
            files: tuple = ()
            atoms: tuple = ()

        rmap = Map((Rec(str(tmp_path / ".claude/skills/x/SKILL.md"), "skills", str(tmp_path / ".claude/skills/x")),))
        findings = [
            _finding("CORE:C:0044", "warning", "Overlap", partner_file="AGENTS.md", overlap_pct=30, line=4),
            _finding(
                "CORE:C:0044", "warning", "Overlap", partner_file=".claude/skills/x/SKILL.md", overlap_pct=62, line=11
            ),
        ]
        lines: list[str] = []
        monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
        triage_view.print_file_card(
            "CLAUDE.md",
            findings,
            triage_view.CardContext(
                sev_icons={},
                verbose=True,
                anchors=RunContext().home().anchors(tmp_path),
                element_of=namer(rmap, tmp_path, _HOME),
                run=RunContext(),
                surface_tables=agent_surface_tables(RunContext()),
            ),
            classify_regime({}),
        )
        rows = [r for r in lines if "CORE:C:0044" in r]
        assert "overlaps 62% with x (skill)" in rows[0] and "CORE:C:0044" in rows[0]
        assert "overlaps 30% with AGENTS.md" in rows[1]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_one_row_per_partner_element_keeps_the_highest_percentage(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        from dataclasses import dataclass

        @dataclass
        class Rec:
            path: str
            type: str = "skills"
            skill: str = ""
            agent: str = "claude"

        @dataclass
        class Map:
            files: tuple = ()
            atoms: tuple = ()

        folder = str(tmp_path / ".claude/skills/bootstrap")
        rmap = Map((Rec(folder + "/SKILL.md", "skills", folder), Rec(folder + "/ref.md", "skills", folder)))
        findings = [
            _finding(
                "CORE:C:0044",
                "warning",
                "Overlap",
                partner_file=".claude/skills/bootstrap/ref.md",
                overlap_pct=27,
                line=4,
            ),
            _finding(
                "CORE:C:0044",
                "warning",
                "Overlap",
                partner_file=".claude/skills/bootstrap/SKILL.md",
                overlap_pct=30,
                line=11,
            ),
        ]
        lines: list[str] = []
        monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
        triage_view.print_file_card(
            "CLAUDE.md",
            findings,
            triage_view.CardContext(
                sev_icons={},
                verbose=True,
                anchors=RunContext().home().anchors(tmp_path),
                element_of=namer(rmap, tmp_path, _HOME),
                run=RunContext(),
                surface_tables=agent_surface_tables(RunContext()),
            ),
            classify_regime({}),
        )
        rows = [r for r in lines if "CORE:C:0044" in r]
        assert len(rows) == 1
        assert "overlaps 30% with bootstrap (skill)" in rows[0]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_same_named_partner_skills_are_disambiguated(self, monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
        from types import SimpleNamespace

        def rec(folder: str) -> SimpleNamespace:
            return SimpleNamespace(
                path=(tmp_path / folder / "SKILL.md").as_posix(),
                type="skills",
                skill=(tmp_path / folder).as_posix(),
                agent="claude",
            )

        rmap = SimpleNamespace(files=(rec(".claude/skills/foo"), rec(".agents/skills/foo")), atoms=())
        findings = [
            _finding(
                "CORE:C:0044", "warning", "Overlap", partner_file=".claude/skills/foo/SKILL.md", overlap_pct=40, line=4
            ),
            _finding(
                "CORE:C:0044", "warning", "Overlap", partner_file=".agents/skills/foo/SKILL.md", overlap_pct=30, line=5
            ),
        ]
        lines: list[str] = []
        monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
        triage_view.print_file_card(
            "CLAUDE.md",
            findings,
            triage_view.CardContext(
                sev_icons={},
                verbose=True,
                anchors=RunContext().home().anchors(tmp_path),
                element_of=namer(rmap, tmp_path, _HOME),
                run=RunContext(),
                surface_tables=agent_surface_tables(RunContext()),
            ),
            classify_regime({}),
        )
        rows = [r for r in lines if "CORE:C:0044" in r]
        assert len(rows) == 2
        assert "overlaps 40% with foo (skill, .claude/skills/foo)" in rows[0]
        assert "overlaps 30% with foo (skill, .agents/skills/foo)" in rows[1]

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

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_default_view_renders_overlap_as_file_level_rows(self, monkeypatch, tmp_path) -> None:
        findings = [
            *[
                _finding(
                    "CORE:C:0044",
                    "warning",
                    "Overlap",
                    partner_file="AGENTS.md",
                    overlap_pct=62,
                    line=i,
                    impact_tier="gate_mover",
                )
                for i in range(5)
            ],
            _finding("CORE:C:0042", "warning", "Vague instruction", line=9),
        ]
        lines = self._card(monkeypatch, findings, False, tmp_path)
        rows = [r for r in lines if "CORE:C:0044" in r]
        assert len(rows) == 1 and "overlaps 62% with AGENTS.md" in rows[0] and "CORE:C:0044" in rows[0]
        assert not any("of the instructions in this file" in r or "\u00d75" in r for r in lines)
        assert any("Vague instruction" in r for r in lines)

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize("verbose", [False, True])
    def test_overlap_member_is_pulled_out_of_its_packed_sentence_owner(self, monkeypatch, tmp_path, verbose) -> None:
        findings = [
            _finding("CORE:C:0058", "warning", "This sentence holds 2 instructions", line=24),
            _finding(
                "CORE:C:0044",
                "warning",
                "Overlap",
                partner_file="AGENTS.md",
                overlap_pct=38,
                line=24,
                pi=3,
                impact_tier="gate_mover",
            ),
            _finding("CORE:E:0004", "warning", "Too brief", line=24, pi=4, impact_tier="conditional"),
        ]
        lines = self._card(monkeypatch, findings, verbose, tmp_path)
        overlap = [r for r in lines if "overlaps 38% with AGENTS.md" in r]
        assert len(overlap) == 1 and "L24" not in overlap[0]
        assert any("This sentence holds 2 instructions" in r for r in lines)
        assert any("Too brief" in r for r in lines)  # the owner keeps its other members

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_partner_inside_the_same_skill_is_named_by_its_path_in_the_skill(self, monkeypatch, tmp_path) -> None:
        from types import SimpleNamespace

        folder = str(tmp_path / ".claude/skills/bootstrap")
        rec = lambda rel: SimpleNamespace(path=f"{folder}/{rel}", type="skills", skill=folder, agent="claude")  # noqa: E731
        rmap = SimpleNamespace(files=(rec("SKILL.md"), rec("references/bootstrap-workflow.md")), atoms=())
        findings = [
            _finding(
                "CORE:C:0044",
                "warning",
                "Overlap",
                partner_file=".claude/skills/bootstrap/SKILL.md",
                overlap_pct=62,
                line=3,
            )
        ]
        lines = self._card(
            monkeypatch, findings, False, tmp_path, rmap, ".claude/skills/bootstrap/references/bootstrap-workflow.md"
        )
        rows = [r for r in lines if "CORE:C:0044" in r]
        assert "overlaps 62% with SKILL.md (same skill)" in rows[0]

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

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_partners_come_from_the_cross_file_rows_when_the_finding_names_none(self, monkeypatch, tmp_path) -> None:
        from types import SimpleNamespace

        from reporails_cli.formatters.text.display_constants import partner_lookup

        rmap = self._skill_map(tmp_path, "skills/foo", "skills/bar", files=("SKILL.md", "ref.md"))
        cross = SimpleNamespace(
            cross_file=(
                SimpleNamespace(finding_type="overlap", file_1="skills/foo/SKILL.md", file_2="skills/foo/ref.md"),
                SimpleNamespace(finding_type="overlap", file_1="skills/foo/SKILL.md", file_2="skills/bar/SKILL.md"),
            ),
            cross_file_coordinates=(),
        )
        lines: list[str] = []
        monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
        findings = [
            _finding("CORE:C:0044", "warning", "Overlap", line=3),
            _finding("CORE:C:0044", "warning", "Overlap", line=4),
        ]
        triage_view.print_file_card(
            "skills/foo/SKILL.md",
            findings,
            triage_view.CardContext(
                sev_icons={},
                verbose=True,
                anchors=RunContext().home().anchors(tmp_path),
                element_of=namer(rmap, tmp_path, _HOME),
                partners_of=partner_lookup(cross, PathAnchors(tmp_path, (_HOME,))),
                run=RunContext(),
                surface_tables=agent_surface_tables(RunContext()),
            ),
            classify_regime({}),
        )
        rows = [r for r in lines if "CORE:C:0044" in r]
        assert len(rows) == 2 and "%" not in "".join(rows)
        assert "overlaps with bar (skill)" in rows[0]
        assert "overlaps with ref.md (same skill)" in rows[1]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_memory_partner_is_named_by_stem_and_outside_files_by_the_header_path(self, monkeypatch, tmp_path) -> None:
        from types import SimpleNamespace

        mem = (tmp_path / "memory" / "feedback_surface_progress_on_background_work.md").as_posix()
        rmap = SimpleNamespace(files=(SimpleNamespace(path=mem, type="memory", skill="", agent="claude"),), atoms=())
        lines: list[str] = []
        monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
        findings = [
            _finding("CORE:C:0044", "warning", "Overlap", partner_file=mem, overlap_pct=42, line=3),
            _finding(
                "CORE:C:0044",
                "warning",
                "Overlap",
                partner_file="/etc/elsewhere/memory/other.md",
                overlap_pct=20,
                line=4,
            ),
        ]
        triage_view.print_file_card(
            "CLAUDE.md",
            findings,
            triage_view.CardContext(
                sev_icons={},
                verbose=True,
                anchors=RunContext().home().anchors(tmp_path),
                element_of=namer(rmap, tmp_path, _HOME),
                run=RunContext(),
                surface_tables=agent_surface_tables(RunContext()),
            ),
            classify_regime({}),
        )
        rows = [r for r in lines if "CORE:C:0044" in r]
        assert "overlaps 42% with feedback_surface_progress_on_background_work (memory)" in rows[0]
        assert "overlaps 20% with memory/other.md" in rows[1]


class TestNeutralFileLevelFinding:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_file_level_finding_prints_without_a_blank_line_cell(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A whole-file finding on the neutral card reads as it does on the triaged card: no empty line column."""
        findings = [_finding("CORE:S:0010", "warning", "File count 1 outside bounds", line=0, impact_tier="")]
        out = _render(monkeypatch, findings, None)
        assert "! File count 1 outside bounds" in out

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_line_level_finding_keeps_its_line_cell(self, monkeypatch: pytest.MonkeyPatch) -> None:
        findings = [_finding("CORE:S:0010", "warning", "File count 1 outside bounds", line=7, impact_tier="")]
        assert "! L7    File count 1 outside bounds" in _render(monkeypatch, findings, None)


class TestProDiagnosticsCount:
    @staticmethod
    def _hint(count: int, errors: int):
        from types import SimpleNamespace

        return SimpleNamespace(count=count, error_count=errors, severity="error", diagnostic_type="CORE:C:0044")

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize(
        ("count", "errors", "expected"),
        [
            (1, 1, "⊕ 1 Pro diagnostic (1 error)"),
            (3, 2, "⊕ 3 Pro diagnostics (2 errors)"),
            (1, 0, "⊕ 1 Pro diagnostic"),
        ],
    )
    def test_card_line_agrees_in_number(
        self, monkeypatch: pytest.MonkeyPatch, count: int, errors: int, expected: str
    ) -> None:
        lines: list[str] = []
        monkeypatch.setattr(triage_view.console, "print", lambda *a, **k: lines.append(" ".join(str(x) for x in a)))
        triage_view._print_inline_hints([self._hint(count, errors)], "│")
        assert expected in lines[0]
        assert "Pro diagnostics (1 error)" not in lines[0]
