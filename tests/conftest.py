"""Pytest fixtures for reporails test suite.

Provides reusable fixtures for testing rule validation and scoring.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.suite_env import apply_suite_env, suite_env

if TYPE_CHECKING:
    from reporails_cli.core.platform.dto.models import Rule

# Set at import so import-time reads and `ails` subprocesses see the suite environment too. The CI
# markers stay: they are how pytest itself detects a CI run, and each test drops them below.
apply_suite_env()


@pytest.fixture(autouse=True)
def _fresh_npm_launch(monkeypatch: pytest.MonkeyPatch) -> Generator[None, None, None]:
    """No test inherits the npm launch variable or a cached read of it."""
    from reporails_cli.core.platform.config import bootstrap

    monkeypatch.delenv("AILS_LAUNCHER", raising=False)
    bootstrap.consume_npm_launch.cache_clear()
    yield
    bootstrap.consume_npm_launch.cache_clear()


@pytest.fixture(autouse=True)
def _fresh_mcp_snapshots(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each test starts with no briefed-file baselines held by the MCP server."""
    from reporails_cli.interfaces.mcp import snapshots

    for name in ("_snapshots", "_rule_counts", "_plans"):
        monkeypatch.setattr(snapshots, name, {})
    monkeypatch.setattr(snapshots, "_released", set())


@pytest.fixture(autouse=True)
def _isolate_home(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Generator[None, None, None]:
    """Isolate HOME so a developer's global config can't leak into discovery.

    A real `~/.reporails/config.yml` (`default_agent`), `~/.codex/`, or
    `~/.claude/` on the contributor's machine otherwise alters agent detection
    and config merge, making detection tests pass in clean CI but fail locally.
    Points HOME and the frozen `REPORAILS_HOME` constant at a fresh temp dir so
    every test sees the clean-HOME baseline CI runs under.

    On teardown, reap any mapper daemon this test forked. Each test gets a fresh
    HOME, so a cold `ails check` sees no running daemon and forks a new one
    (~500MB, model-loading) under this test's isolated home. With no teardown those
    daemons accumulate across the run — dozens of ~500MB processes that can exhaust
    the machine. Reaping here (while HOME still points at this test's dir, so the
    right socket is targeted) bounds concurrent daemons to at most one.
    """
    from reporails_cli.core.mapper.daemon import stop_daemon
    from reporails_cli.core.platform.adapters.daemon_socket import UnixDaemonSocket
    from reporails_cli.core.platform.config import bootstrap
    from reporails_cli.core.platform.config.run_context import RunContext

    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    # A CI runner's markers never decide a test result; a test that cares sets its own.
    for name in set(os.environ) - set(suite_env(os.environ)):
        monkeypatch.delenv(name)
    monkeypatch.setattr(bootstrap, "REPORAILS_HOME", home / ".reporails")
    daemon_dir = RunContext().home().daemon_dir
    yield
    stop_daemon(UnixDaemonSocket(), daemon_dir)


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register custom CLI options."""
    parser.addoption(
        "--update-golden",
        action="store_true",
        default=False,
        help="Regenerate golden snapshot expected.json files",
    )


def _apply_layer_marks(items: list[pytest.Item]) -> None:
    """Give each test the `layer_<name>` mark of every layer its `module` marks sit in."""
    scripts = str(Path(__file__).resolve().parents[1] / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    from test_tags import LAYER_PREFIX, MODULE_MARKER, layers_of

    for item in items:
        modules = {arg for mark in item.iter_markers(MODULE_MARKER) for arg in mark.args if isinstance(arg, str)}
        for layer in sorted(layers_of(modules)):
            item.add_marker(getattr(pytest.mark, f"{LAYER_PREFIX}{layer}"))


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Mark each test with its derived layers, then skip tests marked `requires_model` when the model set is absent.

    A runner without the model files (CI) runs the rest of the suite and skips
    exactly the tests that need the mapper model, as `ails check` runs without it.
    """
    _apply_layer_marks(items)
    from reporails_cli.bundled import get_bundled_path
    from reporails_cli.core.mapper.model_manifest import models_present

    if models_present(get_bundled_path() / "models"):
        return
    skip = pytest.mark.skip(reason="Bundled mapper model not available")
    for item in items:
        if item.get_closest_marker("requires_model"):
            item.add_marker(skip)


def skip_if_case_insensitive_fs(root: Path) -> None:
    """Skip the calling test when `root` sits on a case-insensitive filesystem (NTFS, default APFS)."""
    probe = root / "CaseProbe.tmp"
    probe.write_text("x", encoding="utf-8")
    try:
        insensitive = (root / "caseprobe.tmp").exists()
    finally:
        probe.unlink()
    if insensitive:
        pytest.skip("filesystem is case-insensitive")


@pytest.fixture
def update_golden(request: pytest.FixtureRequest) -> bool:
    """Whether to update golden snapshot files instead of comparing."""
    return bool(request.config.getoption("--update-golden"))


# Path to test fixtures
FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    """Return path to fixtures directory."""
    return FIXTURES_DIR


@pytest.fixture
def dev_rules_dir() -> Path:
    """Path to development rules directory (bundled in-repo).

    Skip if not available (e.g. rules not yet copied into repo).
    """
    cli_dir = Path(__file__).resolve().parents[1]  # cli/
    rules_dir = cli_dir / "framework" / "rules"
    if not rules_dir.exists() or not (rules_dir / "core").exists():
        pytest.skip("Development rules directory not available")
    return rules_dir


@pytest.fixture
def agent_file_types() -> list:
    """Return Claude agent file type declarations.

    Skips when framework is not installed (CI without ~/.reporails/rules/).
    """
    from reporails_cli.core.classify import load_file_types
    from reporails_cli.core.platform.config.run_context import RunContext

    result = load_file_types(RunContext().rules().file_type_documents("claude"), "claude")
    if not result:
        pytest.skip("Framework not installed (no agent config available)")
    return result


@pytest.fixture
def temp_project(tmp_path: Path) -> Generator[Path, None, None]:
    """Create a minimal temporary project directory."""
    project = tmp_path / "test_project"
    project.mkdir()

    # Create minimal CLAUDE.md
    claude_md = project / "CLAUDE.md"
    claude_md.write_text("# Test Project\n\nThis is a test project.\n")

    yield project

    # Cleanup handled by tmp_path fixture


@pytest.fixture
def level1_project(tmp_path: Path) -> Generator[Path, None, None]:
    """Create a Level 1 (minimal) project — single AGENTS.md."""
    project = tmp_path / "level1"
    project.mkdir()

    (project / "AGENTS.md").write_text("# My Project\n\nA simple project.\n")

    yield project


@pytest.fixture
def level2_project(tmp_path: Path) -> Generator[Path, None, None]:
    """Create a Level 2 (basic) project — AGENTS.md + CLAUDE.md with sections.

    AGENTS.md is scanned by the generic default (no --agent).
    CLAUDE.md is scanned when tests pass --agent claude.
    """
    project = tmp_path / "level2"
    project.mkdir()

    content = """\
# My Project

A project with structure.

## Commands

- `npm install` - Install dependencies
- `npm test` - Run tests

## Architecture

The project uses a modular architecture.

## Constraints

- MUST use TypeScript
- NEVER commit secrets
"""
    (project / "AGENTS.md").write_text(content)
    (project / "CLAUDE.md").write_text(content)

    yield project


@pytest.fixture
def level3_project(tmp_path: Path) -> Generator[Path, None, None]:
    """Create a Level 3 (structured) project - CLAUDE.md + rules dir."""
    project = tmp_path / "level3"
    project.mkdir()

    (project / "CLAUDE.md").write_text("""\
# My Project

A structured project.

## Commands

- `npm install` - Install dependencies
- MUST run linter before committing

## Architecture

Read `.claude/rules/` for detailed rules.
""")

    # Create rules directory
    rules_dir = project / ".claude" / "rules"
    rules_dir.mkdir(parents=True)

    (rules_dir / "testing.md").write_text("""\
# Testing Rules

- MUST write tests for new features
- NEVER skip failing tests
""")

    yield project


@pytest.fixture
def level5_project(tmp_path: Path) -> Generator[Path, None, None]:
    """Create a Level 5 (governed) project - full setup with backbone."""
    project = tmp_path / "level5"
    project.mkdir()

    (project / "CLAUDE.md").write_text("""\
# My Project

A governed project with full structure.

## Session Start

1. Read `.ails/backbone.yml`
2. Check project status

## Commands

- `npm install` - Install dependencies
- NEVER push directly to main

## Architecture

See component documentation.
""")

    # Create rules directory
    rules_dir = project / ".claude" / "rules"
    rules_dir.mkdir(parents=True)

    (rules_dir / "security.md").write_text("""\
# Security Rules

- MUST validate all inputs
- NEVER log secrets
""")

    (rules_dir / "testing.md").write_text("""\
# Testing Rules

- MUST write tests for new features
""")

    # Create skills directory (L5 gate: dynamic_context)
    skills_dir = project / ".claude" / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (skills_dir / "example.md").write_text("# Example skill\n")

    # Create .ails directory with backbone
    ails_dir = project / ".ails"
    ails_dir.mkdir()

    (ails_dir / "backbone.yml").write_text("""\
# Auto-generated by ails map. Customize freely.
version: 3
generator: ails map
agents:
  claude:
    main_instruction_file: CLAUDE.md
    rules: .claude/rules/
    skills: .claude/skills/
""")

    yield project


# --- Rule YAML Fixtures ---


@pytest.fixture
def valid_rule_yaml() -> str:
    """Return a valid checks YAML."""
    return """\
checks:
  - id: test-valid-rule
    message: "Found a TODO comment"
    severity: WARNING
    pattern-regex: "TODO"
    paths:
      include:
        - "**/*.md"
"""


@pytest.fixture
def valid_rule_with_patterns_yaml() -> str:
    """Return a valid rule using patterns block."""
    return """\
checks:
  - id: test-patterns-rule
    message: "File missing required section"
    severity: WARNING
    patterns:
      - pattern-regex: "."
      - pattern-not-regex: "## Commands"
    paths:
      include:
        - "**/*.md"
"""


@pytest.fixture
def invalid_toplevel_pattern_not_regex_yaml() -> str:
    """Return an INVALID rule with pattern-not-regex at top level.

    This is the bug we found - pattern-not-regex requires patterns: block.
    """
    return """\
checks:
  - id: test-invalid-toplevel
    message: "Invalid schema"
    severity: WARNING
    pattern-not-regex: "something"
    paths:
      include:
        - "**/*.md"
"""


# --- Helper Functions ---


def create_temp_rule_file(tmp_path: Path, content: str, name: str = "test-rule.yml") -> Path:
    """Create a temporary rule YAML file."""
    rule_path = tmp_path / name
    rule_path.write_text(content)
    return rule_path


@pytest.fixture
def server_reachable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lets the test's own server stand-in be asked: the suite default runs every check offline."""
    monkeypatch.delenv("AILS_OFFLINE", raising=False)


def ails_client(base_url: str, *, tier: str | None = None, api_key: str | None = None, credential: Any = None) -> Any:
    """An `AilsClient` built with the server URL set in the environment, as a user sets it.

    `api_key` is a sign-in issued by the website at `base_url`, so it may go there; pass `credential` for any other.
    """
    from reporails_cli.core.platform.adapters.api_client import AilsClient
    from reporails_cli.core.platform.dto.sign_in import Credential

    if credential is None and api_key:
        credential = Credential(api_key, base_url, "sign-in")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("AILS_SERVER_URL", base_url)
        return AilsClient(tier or "free", credential)


def rules_from_checks(yml_paths: list[Path]) -> list[Rule]:
    """One `Rule` per distinct owning rule id across the checks of `yml_paths`, each carrying its own checks.

    The files are read through the registry's reader and loader; a missing file or one the
    registry refuses is skipped.
    """
    from reporails_cli.core.lint.regex.not_evaluated import rule_id_of
    from reporails_cli.core.platform.dto.models import Category, Check, Rule, RuleType
    from reporails_cli.core.platform.rules.registry import RuleReadError, read_checks_document
    from reporails_cli.core.platform.rules.rule_builder import load_checks

    by_rule: dict[str, list[Check]] = {}
    for yml_path in yml_paths:
        if not yml_path.exists():
            continue
        try:
            checks = load_checks(read_checks_document(yml_path))
        except (RuleReadError, ValueError):
            continue
        for check in checks:
            by_rule.setdefault(rule_id_of(check.id), []).append(check)
    return [
        Rule(id=rule_id, title="test", category=Category.STRUCTURE, type=RuleType.DETERMINISTIC, checks=checks)
        for rule_id, checks in by_rule.items()
    ]


def run_rule_files(yml_paths: list[Path], target: Path, instruction_files: list[Path] | None = None) -> dict[str, Any]:
    """Compile rule files and scan `instruction_files` with them, returning the SARIF-shaped result.

    A run hands the scan the files it checked; without `instruction_files` the markdown files under `target` are
    the list.
    """
    from reporails_cli.core.lint.regex import scan_ruleset
    from reporails_cli.core.lint.regex.compiler import compile_rules
    from reporails_cli.core.platform.config.run_context import RunContext

    files = sorted(target.rglob("*.md")) if instruction_files is None else instruction_files
    return scan_ruleset(compile_rules(rules_from_checks(yml_paths)).checks, target, files, RunContext().expand_user)


@pytest.fixture
def use_agent_configs(tmp_path_factory: pytest.TempPathFactory):
    """Factory: point the global config's `framework_path` at a rules root holding real agent configs.

    `use({"claude": {"excludes": [...]}})` writes `<root>/claude/config.yml` (`core/` for the generic
    agent) and returns the root. With `keep_bundled=True` the root also carries every bundled rule
    folder (symlinked), so a test that resolves real rules keeps them. A pre-made `root` is used as is.
    """
    import yaml

    from reporails_cli.core.platform.config.bundled import get_bundled_rules_path

    def _use(configs: dict[str, dict[str, Any]], *, keep_bundled: bool = False, root: Path | None = None) -> Path:
        root = root if root is not None else tmp_path_factory.mktemp("rules")
        dirs = {("core" if agent == "generic" else agent): data for agent, data in configs.items()}
        bundled = get_bundled_rules_path()
        if keep_bundled and bundled is not None:
            for entry in bundled.iterdir():
                if entry.name not in dirs:
                    (root / entry.name).symlink_to(entry)
            for name in dirs:
                source = bundled / name
                (root / name).mkdir(exist_ok=True)
                for child in source.iterdir() if source.is_dir() else ():
                    if child.name != "config.yml":
                        (root / name / child.name).symlink_to(child)
        for name, data in dirs.items():
            (root / name).mkdir(exist_ok=True)
            (root / name / "config.yml").write_text(yaml.safe_dump(data), encoding="utf-8")
        home = Path.home() / ".reporails"
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yml").write_text(yaml.safe_dump({"framework_path": str(root)}), encoding="utf-8")
        return root

    return _use
