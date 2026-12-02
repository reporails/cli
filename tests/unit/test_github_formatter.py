"""Tests for the GitHub Actions workflow command formatter.

Tests cover:
- Severity mapping (critical/high → error, medium/low → warning)
- Special character escaping (colons, commas, newlines)
- Combined-result annotations, notices and the trailing JSON line
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingSeverity, FunnelError
from reporails_cli.core.platform.dto.platform import CombinedResult, CombinedStats, ServerReply
from reporails_cli.formatters import github as github_formatter

_ROOT = Path("/proj")


class TestSeverityMapping:
    """Test the workflow command each finding severity maps to."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize(
        "severity, expected",
        [("error", "error"), ("warning", "warning"), ("info", "notice")],
    )
    def test_finding_command(self, severity: FindingSeverity, expected: str) -> None:
        assert github_formatter._finding_command(severity) == expected


class TestEscaping:
    """Test special character escaping in workflow commands."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize(
        "input_str, expected",
        [
            ("a:b", "a%3Ab"),
            ("a,b", "a%2Cb"),
            ("100%", "100%25"),
            ("a\nb", "a%0Ab"),
            ("a\rb", "a%0Db"),
        ],
        ids=["colon", "comma", "percent", "newline", "carriage-return"],
    )
    def test_escape_workflow_property(self, input_str: str, expected: str) -> None:
        assert github_formatter._escape_workflow_property(input_str) == expected

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize(
        "input_str, expected",
        [
            ("100%", "100%25"),
            ("line1\nline2", "line1%0Aline2"),
            ("a:b", "a:b"),  # data does NOT escape colons
        ],
        ids=["percent", "newline", "preserves-colon"],
    )
    def test_escape_workflow_data(self, input_str: str, expected: str) -> None:
        assert github_formatter.escape_workflow_data(input_str) == expected

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_percent_in_message_escaped_before_other_chars(self) -> None:
        """Percent must be escaped first to avoid double-escaping."""
        result = github_formatter.escape_workflow_data("100%\n")
        assert result == "100%25%0A"

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_percent_in_property_escaped_before_other_chars(self) -> None:
        result = github_formatter._escape_workflow_property("100%\n:")
        assert result == "100%25%0A%3A"


def _combined_result(**overrides: object) -> CombinedResult:
    defaults: dict[str, object] = {
        "findings": (),
        "cross_file": (),
        "quality": None,
        "per_file_analysis": (),
        "stats": CombinedStats(total_findings=0, errors=0, warnings=0, infos=0),
        "offline": True,
        "hints": (),
        "cross_file_coordinates": (),
    }
    defaults.update(overrides)
    return CombinedResult(**defaults)  # type: ignore[arg-type]


class TestCombinedAnnotationsServerError:
    """A server rejection/timeout/network failure must surface as a
    `::warning::` annotation, not silently vanish alongside `offline: true`."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_rejection_emits_named_warning_and_json_field(self) -> None:
        server_error = FunnelError(
            error="payload_too_large", tier="free", upgrade_url="https://reporails.com/account", status=413
        )
        output = github_formatter.format_combined_annotations(
            RunContext(), _combined_result(reply=ServerReply(server_error=server_error)), _ROOT
        )
        lines = output.strip().split("\n")
        assert lines[0].startswith("::warning ")
        assert "payload_too_large" in lines[0]
        data = json.loads(lines[-1])
        assert data["server_error"]["error"] == "payload_too_large"
        assert data["server_error"]["status"] == 413


@dataclass(frozen=True)
class _FileRecord:
    path: str
    skill: str = ""


@dataclass(frozen=True)
class _RulesetMap:
    files: tuple = ()


class TestFileLevelAnnotationLine:
    """A file-level finding (no specific line — e.g. `CORE:S:0024` unresolved-import or
    `CORE:G:0001` not-a-git-repo) carries `line: 0` in the finding data. GitHub's own
    workflow-command grammar has no line 0: the fix omits
    the `line=` property entirely for such a finding, the form GitHub's docs use for a
    file-level annotation, rather than substituting an arbitrary line number."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_line_zero_finding_omits_the_line_property(self) -> None:
        from reporails_cli.core.platform.dto.diagnostics import FindingItem

        result = _combined_result(
            findings=(FindingItem(file="CLAUDE.md", line=0, severity="error", rule="CORE:S:0024", message="m"),),
            stats=CombinedStats(total_findings=1, errors=1, warnings=0, infos=0),
        )

        line = github_formatter.format_combined_annotations(RunContext(), result, _ROOT).strip().split("\n")[0]

        assert line.startswith("::error file=CLAUDE.md,title=")
        assert "line=0" not in line
        assert ",line=" not in line


class TestCombinedAnnotationsNotices:
    """Account notices reach CI as workflow commands, every run."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_a_promo_gets_no_annotation_and_the_rest_are_unchanged(self) -> None:
        from reporails_cli.core.platform.dto.diagnostics import Notice

        notices = (
            Notice("ad", "info", "Fixture promo", "https://example.test/h", kind="promo"),
            Notice("ad2", "warn", "Loud", kind="promo"),
            Notice("pro", "info", "Pro ends soon", ""),
        )
        output = github_formatter.format_combined_annotations(
            RunContext(), _combined_result(reply=ServerReply(notices=notices)), _ROOT
        )
        lines = output.split("\n")
        assert lines[0] == "::notice title=reporails::Pro ends soon"
        assert [line for line in lines if line.startswith("::")] == [lines[0]]
