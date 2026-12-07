"""The shipped hook event-name rules, run the way a project check runs them.

Each test writes one agent's hook config into a project and reads the finding the
agent's `hook-valid-event-types` rule reports: an event name the agent does not
recognise is an error, reported once on the line of its first hook.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.lint.rule_runner import run_m_probes
from reporails_cli.core.pipeline.assemble import lint_request_local
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import LocalFinding
from reporails_cli.core.platform.dto.pipeline import AssembleInputs
from reporails_cli.core.platform.rules.registry import load_rules, structural_rule_ids

pytestmark = pytest.mark.module(
    "src/reporails_cli/core/lint/mechanical/hook_handlers.py",
    "src/reporails_cli/core/platform/utils/hook_config.py",
    "src/reporails_cli/core/platform/rules/registry.py",
    "src/reporails_cli/core/pipeline/assemble.py",
)

MAIN_FILE = "# Test Project\n\nAlways run the tests before pushing.\n"

# agent -> (main file, config file, config with a misspelled event, config with recognised events only).
# The misspelled event holds two hooks, marked `typo1` and `typo2`; a recognised event sits beside it.
CASES = {
    "claude": (
        "CLAUDE.md",
        ".claude/settings.json",
        '{\n  "hooks": {\n    "PreToolUse": [\n'
        '      {"matcher": "Bash", "hooks": [{"type": "command", "command": "ok"}]}\n'
        '    ],\n    "pretooluse": [\n      {"matcher": "Bash", "hooks": [\n'
        '        {"type": "command", "command": "typo1"},\n'
        '        {"type": "command", "command": "typo2"}\n      ]}\n    ]\n  }\n}\n',
        '{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "ok"}]}]}}',
    ),
    "cursor": (
        "AGENTS.md",
        ".cursor/hooks.json",
        '{\n  "version": 1,\n  "hooks": {\n    "stop": [\n      {"type": "command", "command": "ok"}\n    ],\n'
        '    "Stop": [\n      {"type": "command", "command": "typo1"},\n'
        '      {"type": "command", "command": "typo2"}\n    ]\n  }\n}\n',
        '{"version": 1, "hooks": {"stop": [{"type": "command", "command": "ok"}]}}',
    ),
    "copilot": (
        ".github/copilot-instructions.md",
        ".github/hooks/hooks.json",
        '{\n  "version": 1,\n  "hooks": {\n    "preToolUse": [\n      {"type": "command", "bash": "ok"}\n    ],\n'
        '    "pretooluse": [\n      {"type": "command", "bash": "typo1"},\n'
        '      {"type": "command", "bash": "typo2"}\n    ]\n  }\n}\n',
        '{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "ok"}],'
        ' "Stop": [{"type": "command", "bash": "ok"}]}}',
    ),
    "antigravity": (
        "AGENTS.md",
        ".agents/hooks.json",
        '{\n  "gate": {\n    "PostToolUse": [\n'
        '      {"matcher": "x", "hooks": [{"type": "command", "command": "ok"}]}\n'
        '    ],\n    "posttooluse": [\n      {"matcher": "x", "hooks": [\n'
        '        {"type": "command", "command": "typo1"},\n'
        '        {"type": "command", "command": "typo2"}\n      ]}\n    ]\n  }\n}\n',
        '{"gate": {"PostToolUse": [{"matcher": "x", "hooks": [{"type": "command", "command": "ok"}]}]}}',
    ),
    "codex": (
        "AGENTS.md",
        ".codex/hooks.json",
        '{\n  "hooks": {\n    "SessionStart": [\n'
        '      {"hooks": [{"type": "command", "command": "ok"}]}\n'
        '    ],\n    "OnToolUse": [\n      {"hooks": [\n'
        '        {"type": "command", "command": "typo1"},\n'
        '        {"type": "command", "command": "typo2"}\n      ]}\n    ]\n  }\n}\n',
        '{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "ok"}]}]}}',
    ),
}

CODEX_TOML = (
    '[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "ok"\n\n'
    '[[hooks.PreToolUes]]\n[[hooks.PreToolUes.hooks]]\ntype = "command"\ncommand = "typo1"\n'
)


def _event_rule_id(agent: str) -> str:
    """The id of the agent's hook event-name rule."""
    (rule_id,) = [
        r for r, rule in load_rules(RunContext(), agent=agent).items() if rule.slug == "hook-valid-event-types"
    ]
    return rule_id


def _project(tmp_path: Path, agent: str, body: str) -> tuple[Path, list[Path]]:
    main_rel, config_rel = CASES[agent][0], CASES[agent][1]
    project = tmp_path / "proj"
    files = []
    for rel, text in ((main_rel, MAIN_FILE), (config_rel, body)):
        path = project / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        files.append(path)
    return project, files


def _findings(project: Path, files: list[Path], agent: str) -> list[LocalFinding]:
    """The local findings, without the inherited check on hook content outside a `hooks` key."""
    return [
        f
        for f in run_m_probes(
            RunContext(),
            project,
            files,
            agent=agent,
            exclusions=load_run_exclusions(RunContext().project_config(project), project),
        )
        if f.check_id != "CORE.S.0027.has-hooks-key"
    ]


def _first_hook_line(body: str) -> int:
    return next(i for i, text in enumerate(body.splitlines(), 1) if "typo1" in text)


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", sorted(CASES))
def test_misspelled_event_is_one_error_on_its_first_hook(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """A misspelled event beside a valid one gives one error, however many hooks sit under it."""
    body = CASES[agent][2]
    project, files = _project(tmp_path, agent, body)
    rule_id = _event_rule_id(agent)
    hits = [f for f in _findings(project, files, agent) if f.rule == rule_id]
    assert [(f.line, f.severity) for f in hits] == [(_first_hook_line(body), "error")]


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", sorted(CASES))
def test_two_misspelled_events_are_two_findings(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """Each distinct misspelled event is its own finding, each on its own first hook."""
    valid = {
        "claude": "PreToolUse",
        "cursor": "stop",
        "copilot": "preToolUse",
        "antigravity": "PostToolUse",
        "codex": "SessionStart",
    }[agent]
    body = CASES[agent][2].replace(f'"{valid}"', f'"{valid}x"', 1)
    project, files = _project(tmp_path, agent, body)
    rule_id = _event_rule_id(agent)
    lines = sorted(f.line for f in _findings(project, files, agent) if f.rule == rule_id)
    typo_line = _first_hook_line(body)
    assert len(lines) == 2
    assert typo_line in lines
    assert lines[0] < typo_line


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", sorted(CASES))
def test_event_finding_is_sent_as_an_error_entry(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """The rule is structural and its finding reaches the diagnostics request as a located error."""
    body = CASES[agent][2]
    project, files = _project(tmp_path, agent, body)
    rule_id = _event_rule_id(agent)
    assert rule_id in structural_rule_ids(RunContext(), agent)
    inputs = AssembleInputs(
        m_findings=_findings(project, files, agent),
        content_findings=[],
        client_findings=[],
        ruleset_map=None,
        scan_root=project,
        filter_agents=None,
        effective_agent=agent,
        lint_result=None,
        project_config=RunContext().project_config(project),
    )
    entries, _ = lint_request_local(RunContext(), inputs)
    sent = [(e.file, e.line, e.severity) for e in entries if e.rule == rule_id]
    assert sent == [((project / CASES[agent][1]).as_posix(), _first_hook_line(body), "error")]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_codex_config_toml_misspelled_event_is_one_error(tmp_path: Path, dev_rules_dir: Path) -> None:
    """A misspelled event in a `config.toml` `[hooks]` table is one error on its first hook."""
    project = tmp_path / "proj"
    files = []
    for rel, text in (("AGENTS.md", MAIN_FILE), (".codex/config.toml", CODEX_TOML)):
        path = project / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        files.append(path)
    rule_id = _event_rule_id("codex")
    assert rule_id in structural_rule_ids(RunContext(), "codex")
    hits = [f for f in _findings(project, files, "codex") if f.rule == rule_id]
    assert [(f.line, f.severity) for f in hits] == [(7, "error")]


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", sorted(CASES))
def test_recognised_events_give_no_finding(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """A config holding only recognised events draws no finding from the rule."""
    project, files = _project(tmp_path, agent, CASES[agent][3])
    rule_id = _event_rule_id(agent)
    assert [f for f in _findings(project, files, agent) if f.rule == rule_id] == []
