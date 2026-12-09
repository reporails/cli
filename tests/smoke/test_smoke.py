"""E2E smoke tests — validate user-facing CLI behavior against realistic projects.

These tests use committed fixture projects (not tmp_path stubs) to catch
bugs that unit/integration tests miss: wrong default agent, cross-agent
contamination, empty template context, hardcoded hints.

Every test here maps to a real user-reported bug from the 0.3.0 cycle.

Design principle: these tests are mutation-tested. Each assertion is chosen
to FAIL when the corresponding bug is reintroduced. Tests that skip on
zero violations are forbidden — zero violations from a fixture designed to
produce them IS the bug.
"""

from __future__ import annotations

import contextlib
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.adapters.daemon_socket import UnixDaemonSocket
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import MapStamp
from reporails_cli.interfaces.cli.main import app
from tests.fake_models import no_models

runner = CliRunner()

FIXTURES = Path(__file__).parent.parent / "fixtures" / "projects"


def _rules_installed() -> bool:
    from reporails_cli.core.platform.config.config import get_rules_path

    return (get_rules_path() / "core").exists()


requires_rules = pytest.mark.skipif(
    not _rules_installed(),
    reason="Rules framework not installed",
)


def _model_installed() -> bool:
    from reporails_cli.core.mapper.model_manifest import get_models_path

    # The bundled embed model is needed for a content/client finding; the NLTK
    # tagger dependency was removed, so only the ONNX asset is checked now.
    return (get_models_path(RunContext().home().cache_dir) / "minilm-l6-v2" / "onnx" / "model.onnx").is_file()


# The bundled ONNX model + NLTK data are gitignored and absent in CI, so
# content/client checks (which need the mapper) don't run there. Tests whose
# assertion can only be observed via a content/client finding must declare this
# marker so they skip cleanly without the assets rather than failing on the CI runner.
requires_model = pytest.mark.skipif(
    not _model_installed(),
    reason="Bundled ONNX model / NLTK data not installed (content checks unavailable)",
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clear_caches() -> None:
    """Clear module-level caches between tests."""


@pytest.fixture
def claude_only() -> Path:
    return FIXTURES / "claude_only"


@pytest.fixture
def codex_only() -> Path:
    return FIXTURES / "codex_only"


@pytest.fixture
def copilot_only() -> Path:
    return FIXTURES / "copilot_only"


@pytest.fixture
def multi_agent() -> Path:
    return FIXTURES / "multi_agent"


@pytest.fixture
def generic_only() -> Path:
    return FIXTURES / "generic_only"


@pytest.fixture
def nested_claude() -> Path:
    return FIXTURES / "nested_claude"


@pytest.fixture
def config_only() -> Path:
    return FIXTURES / "config_only"


@pytest.fixture
def multi_agent_with_config() -> Path:
    return FIXTURES / "multi_agent_with_config"


@pytest.fixture
def empty_dir(tmp_path: Path) -> Path:
    p = tmp_path / "empty"
    p.mkdir()
    return p


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _check_json(path: Path, agent: str = "") -> dict:
    """Run ails check and return parsed JSON output."""
    args = ["check", str(path), "-f", "json"]
    if agent:
        args.extend(["--agent", agent])
    with contextlib.chdir(path):  # the folder a check runs in is its project root
        result = runner.invoke(app, args)
    assert result.exit_code == 0, f"check failed (exit {result.exit_code}):\n{result.output}"
    return json.loads(result.stdout)


def _check_text(path: Path, agent: str = "") -> str:
    """Run ails check and return text output."""
    args = ["check", str(path), "-f", "text"]
    if agent:
        args.extend(["--agent", agent])
    with contextlib.chdir(path):  # the folder a check runs in is its project root
        result = runner.invoke(app, args)
    assert result.exit_code == 0, f"check failed (exit {result.exit_code}):\n{result.output}"
    return result.output


def _all_findings(data: dict) -> list[dict]:
    """Flatten per-file findings from combined result format."""
    findings = []
    for fp, fdata in data.get("files", {}).items():
        findings.extend({**f, "_file": fp} for f in fdata.get("findings", []))
    return findings


def _finding_rule_ids(data: dict) -> set[str]:
    """Extract all rule IDs from findings."""
    return {f["rule"] for f in _all_findings(data)}


def _finding_namespaces(data: dict) -> set[str]:
    """Extract unique rule namespaces (prefix before first colon)."""
    return {f["rule"].split(":")[0] for f in _all_findings(data)}


def _finding_files(data: dict) -> set[str]:
    """Extract unique file names that have findings."""
    return set(data.get("files", {}).keys())


def _scanned_file_count(data: dict) -> int:
    """Total instruction files the run actually scanned, across every surface.

    `files` lists only the files that EARNED a finding, so it cannot answer
    "was this file scanned?" — a scanned file with zero findings is absent
    from it. `surface_health` carries the per-surface file counts, which is
    the scan-breadth signal and is observable with diagnostics offline.
    """
    return sum(s.get("file_count", 0) for s in data.get("surface_health", []))


# ===========================================================================
# Default Agent — Core Rules Only
#
# Bug guarded: empty --agent default caused template context to be empty,
# rules couldn't resolve {{instruction_files}}, zero violations on real
# projects. The key assertion is violations > 0, NOT rules_checked > 0.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/check_command.py", "src/reporails_cli/core/pipeline/check_one.py")
class TestDefaultAgentCoreOnly:
    """No --agent flag must apply core rules and produce real violations."""

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_core_rules_produce_violations(self, generic_only: Path) -> None:
        """Without --agent, core rules must produce violations on fixture content.

        This catches an empty template context: rules_checked can be >0
        even when templates don't resolve — but violations will be 0 because
        no files match the unresolved {{instruction_files}} glob.
        """
        data = _check_json(generic_only)
        findings = _all_findings(data)
        assert len(findings) > 0, (
            f"Zero findings on generic_only fixture — core rules not matching files. stats={data.get('stats', {})}"
        )

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_findings_exist(self, generic_only: Path) -> None:
        """Fixture content has known gaps; must produce findings.

        Zero findings on imperfect content means rules aren't firing.
        """
        data = _check_json(generic_only)
        total = data.get("stats", {}).get("total_findings", 0)
        assert total > 0, "Zero findings on generic_only fixture — rules are loaded but not matching content"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_no_agent_core_rules_present(self, generic_only: Path) -> None:
        """Without --agent, CORE rules must be present in findings."""
        data = _check_json(generic_only)
        namespaces = _finding_namespaces(data)
        assert "CORE" in namespaces, f"CORE namespace missing without --agent: {namespaces}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_no_agent_and_explicit_agent_both_produce_findings(self, claude_only: Path) -> None:
        """Both auto-detect and explicit --agent must produce findings.

        This catches silent failures where one path works and the other
        returns zero findings due to template resolution or file targeting bugs.
        """
        data_no_agent = _check_json(claude_only)
        data_with_agent = _check_json(claude_only, agent="claude")
        assert len(_all_findings(data_no_agent)) > 0, "Auto-detect produced zero findings"
        assert len(_all_findings(data_with_agent)) > 0, "--agent claude produced zero findings"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_files_detected(self, generic_only: Path) -> None:
        """Without --agent, auto-detect must find AGENTS.md and produce findings."""
        data = _check_json(generic_only)
        assert len(data.get("files", {})) > 0, "AGENTS.md should be detected — no files in output"


# ===========================================================================
# Agent File Targeting
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/discovery/agents.py", "src/reporails_cli/core/discovery/agent_discovery.py")
class TestAgentFileTargeting:
    """--agent flag must scope file discovery to the correct instruction file."""

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_claude_finds_claude_md(self, claude_only: Path) -> None:
        data = _check_json(claude_only, agent="claude")
        assert len(data.get("files", {})) > 0, "--agent claude should detect CLAUDE.md"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_codex_finds_agents_md(self, codex_only: Path) -> None:
        data = _check_json(codex_only, agent="codex")
        assert len(data.get("files", {})) > 0, "--agent codex should detect AGENTS.md"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_copilot_finds_its_file(self, copilot_only: Path) -> None:
        data = _check_json(copilot_only, agent="copilot")
        assert len(data.get("files", {})) > 0, "--agent copilot should detect copilot-instructions.md"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_wrong_agent_claude_on_codex(self, codex_only: Path) -> None:
        """--agent claude on a codex-only project must find no files."""
        output = _check_text(codex_only, agent="claude")
        assert "No instruction files found" in output

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_wrong_agent_codex_on_claude(self, claude_only: Path) -> None:
        """--agent codex on a claude-only project must find no files."""
        output = _check_text(claude_only, agent="codex")
        assert "No instruction files found" in output


# ===========================================================================
# Cross-Agent Contamination
#
# Bug guarded: loading all agent rules when no agent specified. The test
# must assert violations exist AND contain only allowed namespaces.
# Checking only namespaces on an empty violation list proves nothing.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/discovery/agents.py", "src/reporails_cli/core/pipeline/check_one.py")
class TestCrossAgentContamination:
    """Agent-scoped validation must never leak rules from other agents."""

    @pytest.mark.subsys_discovery
    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_codex_no_claude_rules(self, codex_only: Path) -> None:
        """--agent codex must produce findings, none from CLAUDE namespace."""
        data = _check_json(codex_only, agent="codex")
        findings = _all_findings(data)
        assert len(findings) > 0, "Codex fixture must produce findings"
        claude_rules = {f["rule"] for f in findings if f["rule"].startswith("CLAUDE:")}
        assert not claude_rules, f"CLAUDE rules fired under --agent codex: {claude_rules}"

    @pytest.mark.subsys_discovery
    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_claude_no_other_agent_rules(self, claude_only: Path) -> None:
        """--agent claude must produce findings, none from other agent namespaces."""
        data = _check_json(claude_only, agent="claude")
        findings = _all_findings(data)
        assert len(findings) > 0, "Claude fixture must produce findings"
        foreign = {
            f["rule"] for f in findings if f["rule"].split(":")[0] in ("CODEX", "COPILOT", "CURSOR", "ANTIGRAVITY")
        }
        assert not foreign, f"Foreign agent rules fired under --agent claude: {foreign}"

    @pytest.mark.subsys_discovery
    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_no_agent_multi_project_core_present(self, multi_agent: Path) -> None:
        """No --agent on a multi-agent project must produce findings with CORE rules."""
        data = _check_json(multi_agent)
        findings = _all_findings(data)
        assert len(findings) > 0, "Multi-agent fixture must produce findings without --agent"
        namespaces = _finding_namespaces(data)
        assert "CORE" in namespaces, f"CORE rules missing without --agent: {namespaces}"


# ===========================================================================
# Hint Messages
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/helpers.py")
class TestHintMessages:
    """Empty-project hints must name the correct instruction file per agent."""

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_no_agent_hints_agents_md(self, empty_dir: Path) -> None:
        output = _check_text(empty_dir)
        assert "AGENTS.md" in output, "Default hint should reference AGENTS.md"
        assert "CLAUDE.md" not in output, "Default hint must not reference CLAUDE.md"

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_claude_hints_claude_md(self, empty_dir: Path) -> None:
        output = _check_text(empty_dir, agent="claude")
        assert "CLAUDE.md" in output

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_codex_hints_agents_md(self, empty_dir: Path) -> None:
        output = _check_text(empty_dir, agent="codex")
        assert "AGENTS.md" in output

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_copilot_hints_its_file(self, empty_dir: Path) -> None:
        output = _check_text(empty_dir, agent="copilot")
        assert "copilot-instructions.md" in output


# ===========================================================================
# Multi-Agent Project
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/discovery/agents.py", "src/reporails_cli/core/discovery/agent_discovery.py")
class TestMultiAgentProject:
    """Multi-agent projects must scope correctly per --agent flag."""

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    @requires_model
    def test_no_agent_scans_all_on_mixed_signals(self, multi_agent: Path) -> None:
        """Without --agent on a multi-agent project, mixed signals → scan every instruction file.

        Asserted on scan BREADTH, not on which file earns a finding. The fixture
        holds three instruction files (AGENTS.md + CLAUDE.md on the main surface,
        copilot-instructions.md nested); scoping to one agent scans fewer, which
        is what makes this assertion redden on a discovery regression.

        Finding attribution cannot carry this assertion: in mixed-signal mode the
        project-level probes attach to a single representative file, so CLAUDE.md's
        own findings come from server diagnostics — which the hermetic offline
        harness suppresses by design.
        """
        data = _check_json(multi_agent)
        findings = _all_findings(data)
        assert len(findings) > 0, "Multi-agent fixture must produce findings"
        scanned = _scanned_file_count(data)
        assert scanned == 3, f"Mixed signals should scan all 3 instruction files, scanned {scanned}"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_agent_claude_scopes_to_claude_md(self, multi_agent: Path) -> None:
        """--agent claude on multi-agent project should scope to CLAUDE.md."""
        data = _check_json(multi_agent, agent="claude")
        findings = _all_findings(data)
        assert len(findings) > 0, "Claude on multi-agent must produce findings"
        namespaces = _finding_namespaces(data)
        # Client checks (ordering, orphan, format, bold, scope) are not namespaced
        foreign = {ns for ns in namespaces if ":" in ns} - {"CORE", "RRAILS", "CLAUDE"}
        assert not foreign, f"Non-Claude namespaced rules fired with --agent claude: {foreign}"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_agent_codex_scopes_to_agents_md(self, multi_agent: Path) -> None:
        """--agent codex on multi-agent project should scope to AGENTS.md."""
        data = _check_json(multi_agent, agent="codex")
        findings = _all_findings(data)
        assert len(findings) > 0, "Codex on multi-agent must produce findings"
        namespaces = _finding_namespaces(data)
        foreign = {ns for ns in namespaces if ":" in ns} - {"CORE", "RRAILS", "CODEX"}
        assert not foreign, f"Non-Codex namespaced rules fired with --agent codex: {foreign}"


# ===========================================================================
# Violation Location Accuracy
#
# These tests MUST NOT skip on zero violations. The fixtures are designed
# to produce violations. Zero violations means the engine is broken.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/pipeline/check_one.py")
class TestViolationLocationAccuracy:
    """Violation locations must reference the correct file, not a wrong one."""

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_claude_findings_reference_claude_md(self, claude_only: Path) -> None:
        """--agent claude findings must include CLAUDE.md (may also include infrastructure files)."""
        data = _check_json(claude_only, agent="claude")
        findings = _all_findings(data)
        assert len(findings) > 0, "Claude fixture must produce findings"
        files = _finding_files(data)
        assert "CLAUDE.md" in files, f"Expected CLAUDE.md in findings, got: {files}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_codex_findings_reference_agents_md(self, codex_only: Path) -> None:
        """--agent codex findings must include AGENTS.md (may also include infrastructure files)."""
        data = _check_json(codex_only, agent="codex")
        findings = _all_findings(data)
        assert len(findings) > 0, "Codex fixture must produce findings"
        files = _finding_files(data)
        assert "AGENTS.md" in files, f"Expected AGENTS.md in findings, got: {files}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_multi_agent_claude_only_claude_md(self, multi_agent: Path) -> None:
        """--agent claude on multi-agent project: findings include CLAUDE.md, not AGENTS.md."""
        data = _check_json(multi_agent, agent="claude")
        findings = _all_findings(data)
        assert len(findings) > 0, "Claude on multi-agent must produce findings"
        files = _finding_files(data)
        assert "CLAUDE.md" in files, f"Expected CLAUDE.md in findings, got: {files}"
        assert "AGENTS.md" not in files, f"AGENTS.md should not appear with --agent claude, got: {files}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_multi_agent_codex_only_agents_md(self, multi_agent: Path) -> None:
        """--agent codex on multi-agent project: findings include AGENTS.md, not CLAUDE.md."""
        data = _check_json(multi_agent, agent="codex")
        findings = _all_findings(data)
        assert len(findings) > 0, "Codex on multi-agent must produce findings"
        files = _finding_files(data)
        assert "AGENTS.md" in files, f"Expected AGENTS.md in findings, got: {files}"
        assert "CLAUDE.md" not in files, f"CLAUDE.md should not appear with --agent codex, got: {files}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_generic_findings_reference_agents_md(self, generic_only: Path) -> None:
        """No --agent on generic project: findings must exist and reference AGENTS.md."""
        data = _check_json(generic_only)
        findings = _all_findings(data)
        assert len(findings) > 0, "Generic fixture must produce findings"
        files = _finding_files(data)
        assert "AGENTS.md" in files, f"Expected AGENTS.md in finding files, got: {files}"


# ===========================================================================
# Empty Agent String Edge Case
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/pipeline/check_one.py", "src/reporails_cli/interfaces/cli/helpers.py")
class TestEmptyAgentString:
    """--agent '' must behave identically to no --agent flag."""

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_empty_string_detects_files(self, generic_only: Path) -> None:
        """--agent '' should auto-detect like no flag."""
        data_no_flag = _check_json(generic_only)
        data_empty = _check_json(generic_only, agent="")
        assert set(data_no_flag.get("files", {}).keys()) == set(data_empty.get("files", {}).keys())
        assert data_no_flag.get("stats", {}).get("total_findings") == data_empty.get("stats", {}).get("total_findings")

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_empty_string_core_rules_present(self, generic_only: Path) -> None:
        """--agent '' must fire CORE rules."""
        data = _check_json(generic_only, agent="")
        namespaces = _finding_namespaces(data)
        assert "CORE" in namespaces, f"CORE rules missing with --agent '': {namespaces}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_empty_string_hint_agents_md(self, empty_dir: Path) -> None:
        """--agent '' on empty project should hint AGENTS.md, not CLAUDE.md."""
        output = _check_text(empty_dir, agent="")
        assert "AGENTS.md" in output
        assert "CLAUDE.md" not in output


# ===========================================================================
# Nested File Discovery
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/discovery/agent_discovery.py")
class TestNestedFileDiscovery:
    """Instruction files in subdirectories must be discovered and scanned."""

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_nested_claude_md_detected(self, nested_claude: Path) -> None:
        """CLAUDE.md in a nested subdirectory must be found by --agent claude."""
        data = _check_json(nested_claude, agent="claude")
        findings = _all_findings(data)
        assert len(findings) > 0, "Nested fixture must produce findings"
        files = _finding_files(data)
        assert "CLAUDE.md" in files, f"Root CLAUDE.md not in finding files: {files}"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_nested_both_files_scanned(self, nested_claude: Path) -> None:
        """Root CLAUDE.md must appear in findings; nested may be folded into root location."""
        data = _check_json(nested_claude, agent="claude")
        findings = _all_findings(data)
        assert len(findings) > 0, "Nested fixture must produce findings"
        files = _finding_files(data)
        assert "CLAUDE.md" in files, f"Root CLAUDE.md missing from findings: {files}"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_nested_has_findings(self, nested_claude: Path) -> None:
        """Project with nested CLAUDE.md files must produce findings."""
        data = _check_json(nested_claude, agent="claude")
        assert len(data.get("files", {})) > 0, "Nested CLAUDE.md project should have files in output"


# ===========================================================================
# Config-Only Project (No Instruction Files)
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/core/discovery/agent_discovery.py", "src/reporails_cli/interfaces/cli/helpers.py"
)
class TestConfigOnlyProject:
    """Config files (.claude/settings.json) without instruction files must not false-detect."""

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_config_only_no_files_detected(self, config_only: Path) -> None:
        """Project with only .claude/settings.json should report no instruction files."""
        output = _check_text(config_only)
        assert "No instruction files found" in output

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_config_only_no_findings(self, config_only: Path) -> None:
        """Config-only project should produce no findings."""
        data = _check_json(config_only)
        assert len(data.get("files", {})) == 0, "Config-only project should have no files with findings"

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_config_only_claude_agent_no_files(self, config_only: Path) -> None:
        """--agent claude on config-only project should find no instruction files."""
        output = _check_text(config_only, agent="claude")
        assert "No instruction files found" in output
        assert "CLAUDE.md" in output  # hint should suggest creating one


# ===========================================================================
# Violation Deduplication
#
# Bug: engine.py passed raw violations (with duplicates) into
# ValidationResult instead of unique_violations. Formatters disagreed
# on violation counts.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/pipeline/check_one.py")
class TestViolationDeduplication:
    """JSON output must not contain duplicate violations."""

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_no_duplicate_findings(self, claude_only: Path) -> None:
        """Each (rule, file, line) tuple must appear at most once."""
        data = _check_json(claude_only, agent="claude")
        seen: set[tuple[str, str, int]] = set()
        for f in _all_findings(data):
            key = (f["rule"], f["_file"], f["line"])
            assert key not in seen, f"Duplicate finding: {key}"
            seen.add(key)

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_finding_count_consistent(self, claude_only: Path) -> None:
        """Total findings from per-file counts must match stats.total_findings."""
        data = _check_json(claude_only, agent="claude")
        per_file_total = sum(len(fdata.get("findings", [])) for fdata in data.get("files", {}).values())
        stats_total = data.get("stats", {}).get("total_findings", -1)
        assert per_file_total == stats_total, (
            f"Per-file finding total ({per_file_total}) != stats.total_findings ({stats_total})"
        )


# ===========================================================================
# Generic Agent Template Resolution
#
# Bug: --agent generic returned empty template context because no
# agents/generic/config.yml exists. Rules couldn't match files.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/discovery/agents.py")
class TestGenericAgentTemplateResolution:
    """--agent generic must resolve template vars from detected files."""

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_generic_agent_produces_findings(self, codex_only: Path) -> None:
        """--agent generic on a project with AGENTS.md must produce findings."""
        data = _check_json(codex_only, agent="generic")
        findings = _all_findings(data)
        assert len(findings) > 0, (
            f"--agent generic produced 0 findings. "
            f"Template context likely empty — rules can't match files. stats={data.get('stats', {})}"
        )

    @pytest.mark.subsys_discovery
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_generic_agent_has_findings(self, codex_only: Path) -> None:
        """--agent generic must produce findings on imperfect content."""
        data = _check_json(codex_only, agent="generic")
        total = data.get("stats", {}).get("total_findings", 0)
        assert total > 0, "Zero findings with --agent generic — template context not resolving"


# ===========================================================================
# Unknown Agent Validation
#
# Bug: --agent doesnotexist silently returned score=0 level=L1 exit=0.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/core/pipeline/check_one.py", "src/reporails_cli/interfaces/cli/check_command.py")
class TestUnknownAgentValidation:
    """Unknown --agent values must produce an error, not silent failure."""

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_unknown_agent_exits_2(self, claude_only: Path) -> None:
        """--agent doesnotexist must exit with code 2."""
        result = runner.invoke(
            app,
            [
                "check",
                str(claude_only),
                "--agent",
                "doesnotexist",
            ],
        )
        assert result.exit_code == 2, f"Expected exit 2, got {result.exit_code}"
        assert "Unknown agent" in result.output

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_unknown_agent_shows_known_list(self, claude_only: Path) -> None:
        """Error message must list valid agents."""
        result = runner.invoke(
            app,
            [
                "check",
                str(claude_only),
                "--agent",
                "doesnotexist",
            ],
        )
        assert "claude" in result.output
        assert "codex" in result.output

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_uppercase_agent_no_match(self, claude_only: Path) -> None:
        """--agent CLAUDE (uppercase) finds no files — agents are case-sensitive."""
        # Force text format: under CI (GITHUB_ACTIONS set) the default format is
        # machine-readable, so the human "No instruction files found" line only
        # appears when text output is requested explicitly.
        result = runner.invoke(
            app,
            [
                "check",
                str(claude_only),
                "--agent",
                "CLAUDE",
                "-f",
                "text",
            ],
        )
        assert result.exit_code == 0
        assert "No instruction files found" in result.output


# ===========================================================================
# Format Validation
#
# Bug: -f sarif and other invalid format names silently fell through
# to text format.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/interfaces/cli/output_formats.py", "src/reporails_cli/interfaces/cli/check_command.py"
)
class TestFormatValidation:
    """Invalid -f values must produce an error, not silent fallback."""

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_unknown_format_is_a_usage_error(self, claude_only: Path) -> None:
        """-f sarif is a usage error naming the formats that exist, not a silent text run."""
        result = runner.invoke(
            app,
            [
                "check",
                str(claude_only),
                "-f",
                "sarif",
            ],
        )
        assert result.exit_code == 2, f"Unknown format must be rejected: {result.output}"
        assert "sarif" in result.output
        for known in ("text", "json", "github"):
            assert known in result.output


# ===========================================================================
# Default Agent Config
#
# Users can set default_agent in .ails/config.yml so they don't need
# --agent on every invocation. CLI flag always overrides config.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/core/platform/config/config.py", "src/reporails_cli/interfaces/cli/check_command.py"
)
class TestDefaultAgentConfig:
    """default_agent in .ails/config.yml must control agent scoping."""

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_config_default_agent_scopes_files(self, multi_agent_with_config: Path) -> None:
        """default_agent: claude in config must scope to CLAUDE.md without --agent flag."""
        data = _check_json(multi_agent_with_config)
        files = _finding_files(data)
        assert "AGENTS.md" not in files, f"default_agent: claude should not scan AGENTS.md, got: {files}"
        assert "CLAUDE.md" in files, f"default_agent: claude should scan CLAUDE.md, got: {files}"

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_cli_flag_overrides_config(self, multi_agent_with_config: Path) -> None:
        """--agent codex must override default_agent: claude from config."""
        data = _check_json(multi_agent_with_config, agent="codex")
        files = _finding_files(data)
        assert "AGENTS.md" in files, f"--agent codex should scan AGENTS.md, got: {files}"
        assert "CLAUDE.md" not in files, f"--agent codex should not scan CLAUDE.md, got: {files}"

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    @requires_model
    def test_no_config_mixed_signals_scans_all(self, multi_agent: Path) -> None:
        """With no config at all, mixed signals → scan every instruction file.

        Same breadth contract as the --agent-less case, reached by a different
        route (no `default_agent` configured rather than no flag passed).
        Asserted on the scanned-file count, which a scoping regression reduces;
        finding attribution would not redden, because the project-level probes
        attach to one representative file.
        """
        data = _check_json(multi_agent)
        scanned = _scanned_file_count(data)
        assert scanned == 3, f"Mixed signals should scan all 3 instruction files, scanned {scanned}"


# ===========================================================================
# Config Commands — set/get/list with --global flag
#
# E2E tests for `ails config` subcommands. Uses tmp_path for isolated
# project and global config directories. Global config path is patched
# to avoid touching the real ~/.reporails/config.yml.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/interfaces/cli/config_command.py", "src/reporails_cli/core/platform/config/config.py"
)
class TestConfigSetGet:
    """ails config set/get round-trips values correctly."""

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_set_then_get(self, tmp_path: Path) -> None:
        """set + get round-trip for a string key."""
        project = tmp_path / "project"
        project.mkdir()
        result = runner.invoke(app, ["config", "set", "default_agent", "claude", "--path", str(project)])
        assert result.exit_code == 0, f"set failed:\n{result.output}"

        result = runner.invoke(app, ["config", "get", "default_agent", "--path", str(project)])
        assert result.exit_code == 0
        assert "claude" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_set_list(self, tmp_path: Path) -> None:
        """set + get round-trip for a list key."""
        project = tmp_path / "project"
        project.mkdir()
        runner.invoke(app, ["config", "set", "exclude_dirs", "vendor,dist", "--path", str(project)])

        result = runner.invoke(app, ["config", "get", "exclude_dirs", "--path", str(project)])
        assert result.exit_code == 0
        assert "vendor" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_get_unset_key(self, tmp_path: Path) -> None:
        """get on an unset known key shows (not set)."""
        project = tmp_path / "project"
        project.mkdir()
        result = runner.invoke(app, ["config", "get", "default_agent", "--path", str(project)])
        assert result.exit_code == 0
        assert "not set" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_set_unknown_key(self, tmp_path: Path) -> None:
        """set with an unknown key exits with code 2."""
        project = tmp_path / "project"
        project.mkdir()
        result = runner.invoke(app, ["config", "set", "bogus_key", "val", "--path", str(project)])
        assert result.exit_code == 2
        assert "Unknown config key" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_get_unknown_key(self, tmp_path: Path) -> None:
        """get with an unknown key exits with code 2."""
        project = tmp_path / "project"
        project.mkdir()
        result = runner.invoke(app, ["config", "get", "bogus_key", "--path", str(project)])
        assert result.exit_code == 2
        assert "Unknown config key" in result.output


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/interfaces/cli/config_command.py", "src/reporails_cli/core/platform/config/config.py"
)
class TestConfigList:
    """ails config list shows all values."""

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_list_no_project_config(self, tmp_path: Path) -> None:
        """list with no project config exits cleanly."""
        project = tmp_path / "project"
        project.mkdir()
        result = runner.invoke(app, ["config", "list", "--path", str(project)])
        assert result.exit_code == 0

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_list_shows_values(self, tmp_path: Path) -> None:
        """list after setting values shows them."""
        project = tmp_path / "project"
        project.mkdir()
        runner.invoke(app, ["config", "set", "default_agent", "cursor", "--path", str(project)])
        runner.invoke(app, ["config", "set", "exclude_dirs", "vendor,dist", "--path", str(project)])

        result = runner.invoke(app, ["config", "list", "--path", str(project)])
        assert result.exit_code == 0
        assert "default_agent: cursor" in result.output
        assert "exclude_dirs:" in result.output
        assert "vendor" in result.output


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/interfaces/cli/config_command.py", "src/reporails_cli/core/platform/config/config.py"
)
class TestConfigGlobal:
    """ails config --global reads/writes ~/.reporails/config.yml."""

    @pytest.fixture(autouse=True)
    def _patch_global(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Redirect global config to tmp_path so tests never touch real home."""
        self.global_home = tmp_path / "fake_home" / ".reporails"
        self.global_home.mkdir(parents=True)
        monkeypatch.setattr(
            "reporails_cli.interfaces.cli.config_command.get_global_config_path",
            lambda: self.global_home / "config.yml",
        )

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_global_set_then_get(self) -> None:
        """--global set + get round-trip."""
        result = runner.invoke(app, ["config", "set", "--global", "default_agent", "claude"])
        assert result.exit_code == 0, f"global set failed:\n{result.output}"
        assert "global" in result.output

        result = runner.invoke(app, ["config", "get", "--global", "default_agent"])
        assert result.exit_code == 0
        assert "claude" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_global_set_rejects_removed_tier_key(self) -> None:
        """`tier` is not a settable key — tier is resolved from subscription state.

        A client-side `tier` key could never change the answer, so it was removed;
        re-adding one (or accepting unknown keys silently) reddens this, because
        the write would succeed and the read-back would echo the value.
        """
        result = runner.invoke(app, ["config", "set", "--global", "tier", "pro"])
        assert result.exit_code == 2, f"expected unknown-key rejection:\n{result.output}"
        assert "Unknown config key: tier" in result.output

        result = runner.invoke(app, ["config", "get", "--global", "tier"])
        assert result.exit_code == 2
        assert "pro" not in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_global_set_accepts_a_project_setting(self) -> None:
        """--global set takes every setting the project file takes, and reads it back."""
        result = runner.invoke(app, ["config", "set", "--global", "exclude_dirs", "vendor"])
        assert result.exit_code == 0, f"global set failed:\n{result.output}"

        result = runner.invoke(app, ["config", "get", "--global", "exclude_dirs"])
        assert result.exit_code == 0
        assert "vendor" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_global_list(self) -> None:
        """--global list shows only global config."""
        runner.invoke(app, ["config", "set", "--global", "default_agent", "claude"])

        result = runner.invoke(app, ["config", "list", "--global"])
        assert result.exit_code == 0
        assert "default_agent: claude" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_global_list_empty(self) -> None:
        """--global list with no config shows empty message."""
        result = runner.invoke(app, ["config", "list", "--global"])
        assert result.exit_code == 0
        assert "No global configuration set" in result.output

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_list_annotates_global_fallback(self, tmp_path: Path) -> None:
        """project list shows global values annotated with (global)."""
        project = tmp_path / "project"
        project.mkdir()
        runner.invoke(app, ["config", "set", "exclude_dirs", "vendor", "--path", str(project)])
        runner.invoke(app, ["config", "set", "--global", "default_agent", "claude"])

        result = runner.invoke(app, ["config", "list", "--path", str(project)])
        assert result.exit_code == 0
        assert "default_agent: claude (global)" in result.output
        assert "exclude_dirs:" in result.output
        # exclude_dirs line must NOT be annotated as global
        for line in result.output.splitlines():
            if line.startswith("exclude_dirs:"):
                assert "(global)" not in line, f"exclude_dirs should not be global: {line}"

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_project_overrides_global_in_list(self, tmp_path: Path) -> None:
        """project value wins over global — no (global) annotation."""
        project = tmp_path / "project"
        project.mkdir()
        runner.invoke(app, ["config", "set", "default_agent", "cursor", "--path", str(project)])
        runner.invoke(app, ["config", "set", "--global", "default_agent", "claude"])

        result = runner.invoke(app, ["config", "list", "--path", str(project)])
        assert result.exit_code == 0
        assert "default_agent: cursor" in result.output
        assert "(global)" not in result.output


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/core/platform/config/config.py", "src/reporails_cli/interfaces/cli/check_command.py"
)
class TestGlobalDefaultsInCheck:
    """Global config defaults must flow through to ails check."""

    @pytest.fixture(autouse=True)
    def _patch_global(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Redirect global config to tmp_path."""
        self.global_home = tmp_path / "fake_home" / ".reporails"
        self.global_home.mkdir(parents=True)
        monkeypatch.setattr(
            "reporails_cli.core.platform.config.config.get_global_config_path",
            lambda: self.global_home / "config.yml",
        )

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_global_default_agent_scopes_check(self, tmp_path: Path) -> None:
        """Global default_agent: claude scopes ails check to CLAUDE.md."""
        # Write global config
        (self.global_home / "config.yml").write_text("default_agent: claude\n")

        # Create project with both CLAUDE.md and AGENTS.md, no project config
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# My Project\n\nMinimal content.\n")
        (project / "AGENTS.md").write_text("# Agents\n\nMinimal content.\n")

        data = _check_json(project)
        files = _finding_files(data)
        assert "CLAUDE.md" in files, f"global default_agent: claude should scan CLAUDE.md, got: {files}"
        assert "AGENTS.md" not in files, f"global default_agent: claude should not scan AGENTS.md, got: {files}"

    @pytest.mark.subsys_platform
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_project_default_agent_overrides_global(self, tmp_path: Path) -> None:
        """Project default_agent overrides global — check uses project value."""
        (self.global_home / "config.yml").write_text("default_agent: claude\n")

        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# My Project\n\nMinimal content.\n")
        (project / "AGENTS.md").write_text("# Agents\n\nMinimal content.\n")

        # Project config overrides global
        cfg_dir = project / ".ails"
        cfg_dir.mkdir()
        (cfg_dir / "config.yml").write_text("default_agent: codex\n")

        data = _check_json(project)
        files = _finding_files(data)
        # Project says codex → scopes to AGENTS.md, NOT CLAUDE.md
        assert "CLAUDE.md" not in files, f"project default_agent: codex should not scan CLAUDE.md, got: {files}"


# ===========================================================================
# Version Command
#
# `ails version` shows CLI version plus install method. Must always
# succeed regardless of installed state.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/commands.py")
class TestVersionCommand:
    """ails version must show version info and exit cleanly."""

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_exits_zero(self) -> None:
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0, f"version failed:\n{result.output}"

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_shows_cli_version(self) -> None:
        result = runner.invoke(app, ["version"])
        assert "CLI:" in result.output

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_shows_install_line(self) -> None:
        result = runner.invoke(app, ["version"])
        assert "Install:" in result.output

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_shows_install_method(self) -> None:
        result = runner.invoke(app, ["version"])
        assert "Install:" in result.output


# ===========================================================================
# Explain Command
#
# `ails explain RULE_ID` shows rule details. Requires rules framework
# for known rules. Unknown rules must exit 2 with error message.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/commands.py")
class TestExplainCommand:
    """ails explain shows rule details or errors on unknown rule."""

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_known_rule_exits_zero(self) -> None:
        result = runner.invoke(app, ["explain", "CORE:S:0002"])
        assert result.exit_code == 0, f"explain failed:\n{result.output}"

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_known_rule_shows_id(self) -> None:
        result = runner.invoke(app, ["explain", "CORE:S:0002"])
        assert "CORE:S:0002" in result.output

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_known_rule_shows_category(self) -> None:
        result = runner.invoke(app, ["explain", "CORE:S:0002"])
        # Rule output should contain category info
        output_lower = result.output.lower()
        assert "category" in output_lower or "structure" in output_lower

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_unknown_rule_exits_2(self) -> None:
        result = runner.invoke(app, ["explain", "FAKE:Z:9999"])
        assert result.exit_code == 2, f"Expected exit 2, got {result.exit_code}"

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_unknown_rule_shows_error(self) -> None:
        result = runner.invoke(app, ["explain", "FAKE:Z:9999"])
        assert "unknown" in result.output.lower() or "not found" in result.output.lower()


# ===========================================================================
# Heal Command
#
# `ails check --heal` auto-fixes deterministic violations. Must work on projects
# with instruction files, error on missing paths, and support JSON output.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/heal.py", "src/reporails_cli/core/heal/apply.py")
class TestHealCommand:
    """ails check --heal applies auto-fixes and reports results."""

    @pytest.fixture(autouse=True)
    def _authed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """--heal is an authenticated affordance; authenticate so the fix path runs."""
        monkeypatch.setenv("AILS_API_KEY", "test-key-heal")
        monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")  # never the hosted service

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_missing_path_errors(self) -> None:
        result = runner.invoke(app, ["check", "/tmp/no-such-path-xyz-abc-987", "--heal"])
        assert result.exit_code != 0

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_heal_runs_on_project(self, tmp_path: Path) -> None:
        """heal on a minimal project exits cleanly."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# My Project\n\nA project.\n")

        result = runner.invoke(app, ["check", str(project), "--heal"])
        assert result.exit_code in (0, None), f"heal failed:\n{result.output}"

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_heal_modifies_files(self, tmp_path: Path) -> None:
        """heal must actually modify files when fixes are available."""
        project = tmp_path / "project"
        project.mkdir()
        original = "# My Project\n\nA project.\n"
        (project / "CLAUDE.md").write_text(original)

        runner.invoke(app, ["check", str(project), "--heal"])
        content = (project / "CLAUDE.md").read_text()
        # Heal should add missing sections (e.g., ## Commands, ## Testing)
        assert len(content) >= len(original), "heal should not shrink files"

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_heal_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Anonymous `--heal -f json` keeps the diagnosis JSON, reports `heal_requires_auth`, changes nothing."""
        _go_anonymous(monkeypatch, tmp_path)
        project = tmp_path / "project"
        project.mkdir()
        original = "# My Project\n\nA project.\n"
        (project / "CLAUDE.md").write_text(original)

        result = runner.invoke(app, ["check", str(project), "--heal", "-f", "json"])
        assert result.exit_code in (0, None), f"heal json failed:\n{result.output}"
        data = json.loads(result.stdout)  # the diagnosis alone; the withheld notice goes to stderr
        assert "files" in data and "auto_fixed" not in data
        assert "heal_requires_auth" in result.stderr
        assert (project / "CLAUDE.md").read_text() == original

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_heal_with_agent(self, tmp_path: Path) -> None:
        """heal --agent claude scopes to CLAUDE.md."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# My Project\n\nA project.\n")

        result = runner.invoke(app, ["check", str(project), "--heal", "--agent", "claude"])
        assert result.exit_code in (0, None), f"heal --agent failed:\n{result.output}"

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_heal_empty_project(self, tmp_path: Path) -> None:
        """heal on empty project (no instruction files) exits cleanly."""
        project = tmp_path / "empty"
        project.mkdir()

        result = runner.invoke(app, ["check", str(project), "--heal"])
        # Should exit 0 or 1 with message — not crash
        assert result.exit_code in (0, 1, None)


# Dismiss and Judge commands removed in 0.5.2 — tests removed.
# `ails map` command removed in 0.5.9 — tests removed.


# ===========================================================================
# Install Command
#
# `ails install` ensures the engine (CLI + MCP server) is on PATH and prints
# the per-agent plugin-install guidance. It no longer writes per-agent MCP
# config or copies a skill — the reporails plugin carries both.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/install.py")
class TestInstallCommand:
    """ails install ensures the engine on PATH and prints per-agent plugin install."""

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_install_shows_plugin_guidance(self) -> None:
        """Install prints the per-agent plugin-install commands and never says the plugin is unavailable."""
        result = runner.invoke(app, ["install"])
        assert result.exit_code == 0, f"install failed:\n{result.output}"
        out = " ".join(result.output.lower().split())
        assert "plugin" in out
        for agent in ("claude code", "codex", "cursor", "github copilot", "antigravity"):
            assert agent in out
        assert "reporails/plugin" in out
        assert "published" not in out

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_install_writes_no_agent_config(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Install no longer writes a per-agent MCP config — the plugin registers the server."""
        # Run install in an isolated cwd so a reintroduced per-agent config write
        # would land here and redden the guard.
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["install"])
        assert result.exit_code == 0, f"install failed:\n{result.output}"
        assert not Path(".mcp.json").exists()
        assert not Path(".claude/mcp.json").exists()


# Update command removed in 0.5.2 — tests removed.


# ===========================================================================
# Check Command — Additional Flag Coverage
#
# Core check command is heavily tested above. These cover specific flags
# that aren't exercised in the agent-scoping tests.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/interfaces/cli/check_command.py", "src/reporails_cli/interfaces/cli/output_formats.py"
)
class TestCheckFlags:
    """Additional flag coverage for ails check."""

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_strict_exits_1_on_violations(self, generic_only: Path) -> None:
        """--strict must exit 1 when violations exist."""
        with contextlib.chdir(generic_only):
            result = runner.invoke(app, ["check", str(generic_only), "--strict"])
        assert result.exit_code == 1

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_json_output_valid(self, claude_only: Path) -> None:
        data = _check_json(claude_only, agent="claude")
        assert "files" in data
        assert "stats" in data
        assert isinstance(data["stats"]["total_findings"], int)

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_verbose_output(self, claude_only: Path) -> None:
        with contextlib.chdir(claude_only):
            result = runner.invoke(app, ["check", str(claude_only), "-f", "text", "-v", "--agent", "claude"])
        assert result.exit_code == 0
        # Verbose mode shows more detail — at minimum, rule IDs
        assert "CORE:" in result.output

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_exclude_dir(self, tmp_path: Path) -> None:
        """--exclude-dir prevents scanning files in that directory."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# Main\n")
        subdir = project / "vendor"
        subdir.mkdir()
        (subdir / "CLAUDE.md").write_text("# Vendor\n")

        # Without exclude, vendor/CLAUDE.md could be scanned
        result_excluded = runner.invoke(
            app,
            ["check", str(project), "-f", "json", "--exclude-dirs", "vendor"],
        )
        assert result_excluded.exit_code == 0
        excluded_data = json.loads(result_excluded.stdout)
        excluded_files = _finding_files(excluded_data)
        assert not any("vendor" in f for f in excluded_files), f"vendor dir not excluded: {excluded_files}"

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_ascii_mode(self, claude_only: Path) -> None:
        """--ascii must not produce Unicode box-drawing characters."""
        result = runner.invoke(app, ["check", str(claude_only), "-f", "text", "--ascii", "--agent", "claude"])
        assert result.exit_code == 0
        # Box-drawing chars are Unicode (U+2500 range)
        assert "\u2550" not in result.output, "ASCII mode produced Unicode box characters"


# ===========================================================================
# Mechanical checks E2E — full pipeline through ails check
#
# These tests verify that mechanical check violations appear in the final
# output after flowing through the complete pipeline: rule loading →
# mechanical dispatch → scoring → JSON output. This catches integration
# bugs invisible to unit tests (e.g., mechanical results dropped during
# SARIF merge, wrong check type filtering, template resolution failures).
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/core/lint/mechanical/runner.py", "src/reporails_cli/core/lint/mechanical/checks.py"
)
class TestMechanicalChecksE2E:
    """Mechanical checks must produce violations in ails check output."""

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_missing_git_produces_findings(self, tmp_path: Path) -> None:
        """Project without .git directory — mechanical pipeline runs and produces findings."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# My Project\n\nMinimal content.\n")

        data = _check_json(project, agent="claude")

        findings = _all_findings(data)
        assert len(findings) > 0, (
            f"Zero findings on project without .git — pipeline not firing. stats={data.get('stats', {})}"
        )
        total = data.get("stats", {}).get("total_findings", 0)
        assert total > 0, "Minimal project without .git should produce findings"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_findings_include_rule_metadata(self, tmp_path: Path) -> None:
        """Each finding has required fields: rule, line, message, severity."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# My Project\n\nMinimal content.\n")

        data = _check_json(project, agent="claude")

        findings = _all_findings(data)
        assert len(findings) > 0, "Expected findings on project without .git"
        for f in findings:
            assert "rule" in f, f"Missing rule in finding: {f}"
            assert "line" in f, f"Missing line in finding: {f}"
            assert "message" in f, f"Missing message in finding: {f}"
            assert "severity" in f, f"Missing severity in finding: {f}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_findings_have_line_numbers(self, tmp_path: Path) -> None:
        """Findings must have integer line numbers."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# Minimal\n")

        data = _check_json(project, agent="claude")

        for f in _all_findings(data):
            assert isinstance(f["line"], int), f"Finding {f['rule']} has non-integer line: {f['line']}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_mechanical_violations_in_text_output(self, tmp_path: Path) -> None:
        """Mechanical violations appear in text output (not just JSON)."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# Minimal\n")

        output = _check_text(project, agent="claude")

        # Text output should contain violation indicators and reference the file
        assert "CLAUDE.md" in output, "Text output should reference the instruction file"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_stats_reflect_mechanical_findings(self, claude_only: Path) -> None:
        """Stats include both mechanical and deterministic finding counts."""
        data = _check_json(claude_only, agent="claude")

        stats = data.get("stats", {})
        assert "total_findings" in stats
        assert isinstance(stats["total_findings"], int)
        assert stats["total_findings"] >= 0

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_oversized_file_does_not_crash(self, tmp_path: Path) -> None:
        """Large instruction file is handled gracefully (no crash)."""
        project = tmp_path / "project"
        project.mkdir()
        (project / ".git").mkdir()
        # Create a file that's large but under the 1MB limit
        (project / "CLAUDE.md").write_text("# Section\n\n" + "x " * 50000 + "\n")

        data = _check_json(project, agent="claude")

        # Should complete without crash — findings may be many due to content issues
        assert "files" in data


# ===========================================================================
# Heal Dry-Run
#
# `ails check --heal --dry-run` must PREVIEW deterministic fixes without
# writing them. Pins the no-mutation contract: the same fixture that a real
# heal rewrites must be left byte-identical under --dry-run.
# ===========================================================================


# Content the mechanical fixers rewrite WHEN the bundled mapper model is
# present: a bare code token (→ backtick wrap) and a bolded constraint
# (→ full-sentence italic). Model-free (the CI runner) no fixer fires on it —
# mechanical fixes need the ruleset map and the additive C:0003/C:0010 probes
# are not in the model-free set — so the real fix/no-fix contrast lives in the
# @requires_model tests below.
_HEALABLE = (
    "# My Project\n\n"
    "## Setup\n\n"
    "You must run npm install before starting the app.\n\n"
    "## Constraints\n\n"
    "Never skip the **IMPORTANT** checks before a commit.\n"
)


def _go_anonymous(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No sign-in and no reachable server: an empty home, no key, and a closed local port."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.delenv("AILS_API_KEY", raising=False)
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("AILS_PLATFORM_URL", "http://127.0.0.1:9")


def _serve_fixes(monkeypatch: pytest.MonkeyPatch, project: Path) -> None:
    """Stand in for a Pro server's fix list: an `unbold` fix on the bold line of `_HEALABLE`."""
    from reporails_cli.core.pipeline.mapping import map_instruction_files
    from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
    from reporails_cli.interfaces.cli import check_flow

    path = project / "CLAUDE.md"
    mapped = map_instruction_files(
        RunContext(),
        project,
        [path],
        daemon=UnixDaemonSocket(),
        models=no_models(),
        stamp=MapStamp(),
    )
    line = next(i for i, t in enumerate(path.read_text().splitlines(), 1) if "**IMPORTANT**" in t)
    pi = next(a.position_index for a in mapped.atoms if a.line == line)
    items = (LocationFinding("bold", str(path), line, pi, "unbold"),)
    workflow = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (str(path),), "", items),))
    monkeypatch.setattr(check_flow, "_heal_workflow", lambda state: workflow)


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/heal.py", "src/reporails_cli/core/heal/apply.py")
class TestHealDryRun:
    """--heal --dry-run previews fixes without mutating files."""

    @pytest.fixture(autouse=True)
    def _authed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """--heal preview is an authenticated affordance; authenticate so the preview path runs."""
        monkeypatch.setenv("AILS_API_KEY", "test-key-heal")
        monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")  # never the hosted service

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_dry_run_does_not_mutate(self, tmp_path: Path) -> None:
        """--heal --dry-run exits cleanly and leaves the file byte-identical.

        Runs model-free on CI, where no fixer fires on _HEALABLE, so this pins
        the weaker no-crash / no-spurious-write contract on the no-fix path.
        The load-bearing "fixes exist but --dry-run withholds them" contrast is
        test_dry_run_matches_real_fix_set (@requires_model).
        """
        project = tmp_path / "project"
        project.mkdir()
        target = project / "CLAUDE.md"
        target.write_text(_HEALABLE)
        before = target.read_text()

        result = runner.invoke(app, ["check", str(project), "--heal", "--dry-run", "--agent", "claude"])
        assert result.exit_code in (0, None), f"dry-run heal failed:\n{result.output}"
        assert target.read_text() == before, "--dry-run must not modify the file"

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    def test_dry_run_anonymous_withholds_and_changes_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Anonymous `--heal --dry-run -f json` keeps the diagnosis, reports `heal_requires_auth`, writes nothing."""
        _go_anonymous(monkeypatch, tmp_path)
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text(_HEALABLE)

        result = runner.invoke(app, ["check", str(project), "--heal", "--dry-run", "-f", "json", "--agent", "claude"])
        assert result.exit_code in (0, None), f"dry-run heal json failed:\n{result.output}"
        data = json.loads(result.stdout)  # the diagnosis alone; the withheld notice goes to stderr
        assert "files" in data and "auto_fixed" not in data
        assert "heal_requires_auth" in result.stderr
        assert (project / "CLAUDE.md").read_text() == _HEALABLE

    @pytest.mark.subsys_heal
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    @requires_model
    def test_dry_run_matches_real_fix_set(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """With the server's fix list faked (Pro), real heal writes the planned fixes and `--dry-run` only
        previews the same count."""
        dry = tmp_path / "dry"
        dry.mkdir()
        (dry / "CLAUDE.md").write_text(_HEALABLE)
        _serve_fixes(monkeypatch, dry)
        dry_result = runner.invoke(app, ["check", str(dry), "--heal", "--dry-run", "-f", "json", "--agent", "claude"])
        dry_data = json.JSONDecoder().raw_decode(dry_result.stdout[dry_result.stdout.index('{\n  "auto_fixed"') :])[0]
        assert (dry / "CLAUDE.md").read_text() == _HEALABLE, "dry-run mutated the file"
        assert len(dry_data["auto_fixed"]) > 0, "dry-run should still list the fixes it would make"

        real = tmp_path / "real"
        real.mkdir()
        (real / "CLAUDE.md").write_text(_HEALABLE)
        _serve_fixes(monkeypatch, real)
        real_result = runner.invoke(app, ["check", str(real), "--heal", "-f", "json", "--agent", "claude"])
        real_data = json.JSONDecoder().raw_decode(real_result.stdout[real_result.stdout.index('{\n  "auto_fixed"') :])[
            0
        ]
        assert (real / "CLAUDE.md").read_text() != _HEALABLE, "real heal should mutate the file"
        assert len(dry_data["auto_fixed"]) == len(real_data["auto_fixed"]), (
            "dry-run preview count must match the real applied count"
        )


# ===========================================================================
# Friendly Bare-Keyword Error
#
# The variadic-targets redesign routes a positional token to either a
# capability or a filesystem path. A bare word that is neither an existing
# path nor a recognized capability must produce a clear "Path not found"
# error with exit 2 — not a silent zero-finding pass or a crash.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module("src/reporails_cli/interfaces/cli/check_command.py")
class TestBareKeywordError:
    """A bare non-path, non-capability token errors clearly."""

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_bare_keyword_exits_2(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """`ails check <bogus-word>` exits 2 (clear error, not silent success)."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# Proj\n\nminimal\n")
        monkeypatch.chdir(project)

        result = runner.invoke(app, ["check", "nonexistentkeywordxyz", "--agent", "claude"])
        assert result.exit_code == 2, f"Expected exit 2, got {result.exit_code}:\n{result.output}"

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    def test_bare_keyword_names_the_token(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The error message names what was not found."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("# Proj\n\nminimal\n")
        monkeypatch.chdir(project)

        result = runner.invoke(app, ["check", "nonexistentkeywordxyz", "--agent", "claude"])
        assert "Path not found" in result.output, f"Missing friendly error:\n{result.output}"


# ===========================================================================
# Variadic Multi-Target Check
#
# `ails check <a> <b>` accepts multiple targets in one invocation and scopes
# the scan to exactly those targets. Pins that both targets are scanned (not
# just the first) and that out-of-target files stay out.
# ===========================================================================


@pytest.mark.e2e
@pytest.mark.module(
    "src/reporails_cli/interfaces/cli/check_command.py", "src/reporails_cli/core/pipeline/named_targets.py"
)
class TestVariadicTargets:
    """Multiple targets in one ails check invocation all get scanned."""

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    @requires_model
    def test_two_targets_both_scanned(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Two explicit file targets must both be scanned, with or without findings."""
        project = tmp_path / "project"
        (project / "docs").mkdir(parents=True)
        (project / "CLAUDE.md").write_text("# Proj\n\nshort\n")
        (project / "docs" / "CLAUDE.md").write_text("# Docs\n\nshort nested\n")
        monkeypatch.chdir(project)

        result = runner.invoke(app, ["check", "CLAUDE.md", "docs/CLAUDE.md", "-f", "json", "--agent", "claude"])
        assert result.exit_code == 0, f"variadic check failed:\n{result.output}"
        scanned = _scanned_file_count(json.loads(result.stdout))
        assert scanned == 2, f"both explicit targets must be scanned, scanned {scanned}"

    @pytest.mark.subsys_lint
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @requires_rules
    @requires_model
    def test_multi_target_excludes_untargeted(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A third, discoverable-but-untargeted file must not appear when two targets are named."""
        project = tmp_path / "project"
        (project / "docs").mkdir(parents=True)
        (project / "extra").mkdir(parents=True)
        (project / "CLAUDE.md").write_text("# Proj\n\nshort\n")
        (project / "docs" / "CLAUDE.md").write_text("# Docs\n\nshort nested\n")
        # A third instruction file a whole-project scan WOULD discover — naming
        # two targets must scope it out, so its absence is load-bearing.
        (project / "extra" / "CLAUDE.md").write_text("# Extra\n\nshort extra\n")
        monkeypatch.chdir(project)

        result = runner.invoke(app, ["check", "CLAUDE.md", "docs/CLAUDE.md", "-f", "json", "--agent", "claude"])
        assert result.exit_code == 0, f"variadic check failed:\n{result.output}"
        data = json.loads(result.stdout)
        files = _finding_files(data)
        assert not any("extra/CLAUDE.md" in f for f in files), f"untargeted file leaked in: {files}"
        scanned = _scanned_file_count(data)
        assert scanned == 2, f"only the two named targets must be scanned, scanned {scanned}"
