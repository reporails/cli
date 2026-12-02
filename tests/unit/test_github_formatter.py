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
    def test_no_server_error_no_warning_line(self) -> None:
        output = github_formatter.format_combined_annotations(RunContext(), _combined_result(), _ROOT)
        lines = output.strip().split("\n")
        # Only the trailing JSON summary line — no findings, no server_error.
        assert len(lines) == 1
        json.loads(lines[0])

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

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_transport_failure_emits_warning(self) -> None:
        server_error = FunnelError(error="network_error", message="Could not reach the diagnostics server")
        output = github_formatter.format_combined_annotations(
            RunContext(), _combined_result(reply=ServerReply(server_error=server_error)), _ROOT
        )
        lines = output.strip().split("\n")
        assert lines[0].startswith("::warning ")
        assert "network_error" in lines[0]
        data = json.loads(lines[-1])
        assert data["server_error"]["error"] == "network_error"
        assert data["server_error"]["status"] is None

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_annotation_message_carries_no_terminal_rich_markup(self) -> None:
        """The `::warning::` annotation echoed
        `format_server_error`'s raw `format_cta` string, so a real rate-limit rejection
        with a resolvable CTA URL put literal `[link=...][bold]...[/bold][/link]` tags
        into the PR annotation text."""
        server_error = FunnelError(
            error="rate_limit_exceeded", tier="free", limit=5, upgrade_url="https://reporails.com/account", status=429
        )
        output = github_formatter.format_combined_annotations(
            RunContext(), _combined_result(reply=ServerReply(server_error=server_error)), _ROOT
        )
        annotation_line = output.strip().split("\n")[0]
        assert "[link=" not in annotation_line
        assert "[bold]" not in annotation_line


@dataclass(frozen=True)
class _FileRecord:
    path: str
    skill: str = ""


@dataclass(frozen=True)
class _RulesetMap:
    files: tuple = ()


class TestCombinedAnnotationsJsonSummary:
    """The trailing JSON line is the same document `--format json` prints.

    Built without the discovery context, `surface_health[].file_count` counts
    only the files that produced findings, so the github summary reported a
    smaller denominator than the json output of the very same run.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_trailing_json_equals_json_formatter_output(self, tmp_path: Path) -> None:
        from reporails_cli.core.platform.dto.diagnostics import FindingItem
        from reporails_cli.formatters import json as json_formatter

        result = _combined_result(
            findings=(
                FindingItem(
                    file=".claude/agents/one.md",
                    line=3,
                    severity="warning",
                    rule="CORE:S:0005",
                    message="too long",
                ),
            ),
            stats=CombinedStats(total_findings=1, errors=0, warnings=1, infos=0),
        )
        ruleset = _RulesetMap(
            files=tuple(
                _FileRecord(path=(tmp_path / ".claude" / "agents" / name).as_posix())
                for name in ("one.md", "two.md", "three.md")
            )
        )

        gh_output = github_formatter.format_combined_annotations(RunContext(), result, tmp_path, ruleset_map=ruleset)
        gh_json = json.loads(gh_output.strip().split("\n")[-1])
        js_json = json_formatter.format_combined_result(RunContext(), result, tmp_path, ruleset_map=ruleset)

        assert gh_json["surface_health"] == js_json["surface_health"]
        # The denominator is the discovered file list, not "files that had findings".
        assert [s["file_count"] for s in gh_json["surface_health"]] == [3]
        assert gh_json == json.loads(json.dumps(js_json))


class TestInfoSeverityAnnotation:
    """`info` findings are informational notes, not CI warnings."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_info_renders_as_notice(self) -> None:
        from reporails_cli.core.platform.dto.diagnostics import FindingItem

        result = _combined_result(
            findings=(
                FindingItem(file="CLAUDE.md", line=1, severity="error", rule="CORE:S:0001", message="e"),
                FindingItem(file="CLAUDE.md", line=2, severity="warning", rule="CORE:S:0002", message="w"),
                FindingItem(file="CLAUDE.md", line=3, severity="info", rule="CORE:S:0003", message="i"),
            ),
            stats=CombinedStats(total_findings=3, errors=1, warnings=1, infos=1),
        )

        lines = github_formatter.format_combined_annotations(RunContext(), result, _ROOT).strip().split("\n")

        assert sum(1 for line in lines if line.startswith("::error ")) == 1
        assert sum(1 for line in lines if line.startswith("::warning ")) == 1
        assert sum(1 for line in lines if line.startswith("::notice ")) == 1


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

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_normal_line_finding_still_carries_its_line(self) -> None:
        from reporails_cli.core.platform.dto.diagnostics import FindingItem

        result = _combined_result(
            findings=(FindingItem(file="CLAUDE.md", line=45, severity="warning", rule="CORE:S:0001", message="m"),),
            stats=CombinedStats(total_findings=1, errors=0, warnings=1, infos=0),
        )

        line = github_formatter.format_combined_annotations(RunContext(), result, _ROOT).strip().split("\n")[0]

        assert "line=45" in line


class TestTrailingJsonElapsedMs:
    """The github trailer lacked `elapsed_ms` although `-f json` carries it on the same run."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_elapsed_ms_rides_the_trailer_when_the_caller_has_one(self) -> None:
        output = github_formatter.format_combined_annotations(
            RunContext(), _combined_result(), _ROOT, elapsed_ms=14158.23
        )
        data = json.loads(output.strip().split("\n")[-1])
        assert data["elapsed_ms"] == 14158.2

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_no_elapsed_ms_key_when_the_caller_passes_none(self) -> None:
        output = github_formatter.format_combined_annotations(RunContext(), _combined_result(), _ROOT)
        data = json.loads(output.strip().split("\n")[-1])
        assert "elapsed_ms" not in data


class TestCombinedAnnotationsNotices:
    """Account notices reach CI as workflow commands, every run."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_notices_are_workflow_commands(self) -> None:
        from reporails_cli.core.platform.dto.diagnostics import Notice

        notices = (
            Notice("pay", "warn", "Payment failed\nfix it 100%", "https://example.test/pay"),
            Notice("pro", "info", "Pro ends soon", ""),
        )
        output = github_formatter.format_combined_annotations(
            RunContext(), _combined_result(reply=ServerReply(notices=notices)), _ROOT
        )
        lines = output.split("\n")
        assert lines[0] == "::warning title=reporails::Payment failed%0Afix it 100%25 https://example.test/pay"
        assert lines[1] == "::notice title=reporails::Pro ends soon"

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
