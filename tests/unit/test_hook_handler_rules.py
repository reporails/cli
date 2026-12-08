"""The shipped hook rules, run the way a project check runs them.

Each test writes one agent's hook config into a project, runs the local rule pass
over it, and reads the findings the hook rule families report: a command handler
needs a command, a handler's type is one the agent runs, a prompt handler needs a
prompt, a command uses the agent's project-directory form, and an event name the
agent does not recognise is an error, reported once per event key on its first hook.

These sit in the unit tier because the local rule pass needs no model and no server,
so it runs in-process for all five agents here; the binary's end-to-end path is
covered by the behave suite.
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
    "src/reporails_cli/core/lint/rule_runner.py",
    "src/reporails_cli/core/platform/rules/registry.py",
    "src/reporails_cli/core/lint/mechanical/hook_handlers.py",
    "src/reporails_cli/core/platform/utils/hook_config.py",
    "src/reporails_cli/core/pipeline/assemble.py",
)

HANDLER_RULE_SLUGS = {
    "hook-command-has-field",
    "hook-handler-has-type",
    "hook-prompt-has-field",
    "hook-uses-project-dir",
}

# (main instruction file, hook config file) per agent.
AGENT_FILES = {
    "claude": ("CLAUDE.md", ".claude/settings.json"),
    "codex": ("AGENTS.md", ".codex/hooks.json"),
    "copilot": (".github/copilot-instructions.md", ".github/hooks/hooks.json"),
    "cursor": ("AGENTS.md", ".cursor/hooks.json"),
    "antigravity": ("AGENTS.md", ".agents/hooks.json"),
}

MAIN_FILE = "# Test Project\n\nAlways run the tests before pushing.\n"


def _handler_rule_ids(agent: str) -> set[str]:
    """The per-handler hook rules active for `agent`."""
    return {
        rule_id for rule_id, rule in load_rules(RunContext(), agent=agent).items() if rule.slug in HANDLER_RULE_SLUGS
    }


def _project(tmp_path: Path, agent: str, body: str, config_rel: str | None = None) -> tuple[Path, list[Path]]:
    """A project holding the agent's main file and one hook config file."""
    main_rel, default_rel = AGENT_FILES[agent]
    project = tmp_path / "proj"
    files = []
    for rel, text in ((main_rel, MAIN_FILE), (config_rel or default_rel, body)):
        path = project / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        files.append(path)
    return project, files


def _handler_findings(tmp_path: Path, agent: str, body: str, config_rel: str | None = None) -> list[tuple[int, str]]:
    """(line, rule) for every per-handler hook finding on the agent's config file."""
    project, files = _project(tmp_path, agent, body, config_rel)
    wanted = _handler_rule_ids(agent)
    return sorted(
        (f.line, f.rule)
        for f in run_m_probes(
            RunContext(),
            project,
            files,
            agent=agent,
            exclusions=load_run_exclusions(RunContext().project_config(project), project),
        )
        if f.rule in wanted
    )


# ---------------------------------------------------------------------------
# Objects that are not hook handlers draw no handler finding
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Every broken handler is found, on its own line
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Each agent's rules keep their meaning
# ---------------------------------------------------------------------------

_BROKEN = [
    pytest.param(
        "claude",
        '{"hooks": {"Stop": [{"hooks": [\n'
        ' {"type": "command"},\n'
        ' {"command": "\\"$CLAUDE_PROJECT_DIR\\"/a.sh"},\n'
        ' {"type": "shell", "command": "$CLAUDE_PROJECT_DIR/b.sh"},\n'
        ' {"type": "prompt", "prompt": ""},\n'
        ' {"type": "agent", "timeout": 60}\n'
        "]}]}}\n",
        [
            (2, "CLAUDE:S:0004"),
            (3, "CLAUDE:S:0006"),
            (4, "CLAUDE:S:0006"),
            (5, "CLAUDE:S:0007"),
            (6, "CLAUDE:S:0007"),
        ],
        id="claude",
    ),
    pytest.param(
        "claude",
        '{"hooks": {"Stop": [{"hooks": [\n'
        ' {"type": "prompt", "prompt": "Check the task is complete."},\n'
        ' {"type": "command", "command": "/home/user/project/.claude/hooks/stop.sh"}\n'
        "]}]}}\n",
        [(3, "CLAUDE:G:0001")],
        id="claude-no-project-dir",
    ),
    pytest.param(
        "codex",
        '{"hooks": {"PreToolUse": [{"matcher": "^Bash$", "hooks": [\n'
        ' {"type": "command", "timeout": 30},\n'
        ' {"command": "./scripts/audit.sh"},\n'
        ' {"type": "prompt"},\n'
        ' {"type": "command", "command": "/home/user/project/guard.sh"}\n'
        "]}]}}\n",
        [
            (2, "CODEX:S:0005"),
            (3, "CODEX:S:0004"),
            (4, "CODEX:S:0004"),
            (4, "CORE:S:0030"),
            (5, "CORE:G:0006"),
        ],
        id="codex",
    ),
    pytest.param(
        "copilot",
        '{"version": 1, "hooks": {"sessionStart": [\n'
        ' {"type": "command", "bash": "./scripts/start.sh", "env": {"LOG_LEVEL": "INFO"}},\n'
        ' {"cwd": "scripts", "env": {"bash": "not the handler\'s own"}},\n'
        ' {"type": "shell", "bash": "./scripts/start.sh"}\n'
        "]}}\n",
        [(3, "COPILOT:S:0005"), (4, "COPILOT:S:0004")],
        id="copilot",
    ),
    pytest.param(
        "cursor",
        '{"version": 1, "hooks": {"afterFileEdit": [\n'
        ' {"command": ".cursor/hooks/format.sh"},\n'
        ' {"timeout": 30},\n'
        ' {"type": "shell", "command": "./a.sh"},\n'
        ' {"type": "prompt", "prompt": ""},\n'
        ' {"command": "/home/user/project/.cursor/hooks/audit.sh"}\n'
        "]}}\n",
        [(3, "CURSOR:S:0004"), (4, "CURSOR:S:0003"), (5, "CURSOR:S:0005"), (6, "CURSOR:G:0001")],
        id="cursor",
    ),
    pytest.param(
        "antigravity",
        "{\n"
        ' "lint": {"PostToolUse": [{"matcher": "run_command", "hooks": [\n'
        '  {"type": "command", "command": "./scripts/lint.sh", "timeout": 10},\n'
        '  {"type": "command", "timeout": 10},\n'
        '  {"type": "prompt", "command": "./scripts/check.sh"}\n'
        " ]}]},\n"
        ' "reminder": {"PreInvocation": [\n'
        '  {"timeout": 10}\n'
        " ]}\n"
        "}\n",
        [(4, "ANTIGRAVITY:S:0003"), (5, "ANTIGRAVITY:S:0002"), (8, "ANTIGRAVITY:S:0003")],
        id="antigravity",
    ),
]


@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(("agent", "body", "expected"), _BROKEN)
def test_each_broken_handler_draws_its_rule_on_its_line(
    tmp_path: Path, dev_rules_dir: Path, agent: str, body: str, expected: list[tuple[int, str]]
) -> None:
    assert _handler_findings(tmp_path, agent, body) == expected


_VALID = [
    pytest.param(
        "claude",
        {
            "permissions": {"deny": ["Read(./secrets/**)"]},
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'}],
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "Edit",
                        "hooks": [
                            {"type": "http", "url": "https://hooks.example.test/edit", "headers": {"X": "1"}},
                            {"type": "mcp_tool", "server": "scanner", "tool": "scan"},
                        ],
                    }
                ],
                "Stop": [{"hooks": [{"type": "prompt", "prompt": "Check that the task is complete."}]}],
            },
            "statusLine": {"type": "command"},
        },
        id="claude",
    ),
    pytest.param(
        "codex",
        {
            "hooks": {
                "PostToolUse": [
                    {
                        "matcher": "Write|Edit",
                        "hooks": [
                            {"type": "command", "command": "./scripts/format.sh"},
                            {"type": "mcp_tool", "server": "scanner", "tool": "scan_patch", "input": {"p": "x"}},
                        ],
                    }
                ]
            }
        },
        id="codex",
    ),
    pytest.param(
        "copilot",
        {
            "version": 1,
            "hooks": {
                "preToolUse": [
                    {"bash": "./scripts/guard.sh", "powershell": "./scripts/guard.ps1", "env": {"A": "1"}},
                    {"type": "http", "url": "https://hooks.example.test/pre"},
                    {"type": "prompt", "prompt": "Check the change."},
                ]
            },
        },
        id="copilot",
    ),
    pytest.param(
        "cursor",
        {
            "version": 1,
            "hooks": {
                "beforeShellExecution": [{"command": "./.cursor/hooks/guard.sh"}],
                "afterFileEdit": [{"command": "$CURSOR_PROJECT_DIR/hooks/format.sh", "matcher": "Write"}],
                "beforeSubmitPrompt": [{"type": "prompt", "prompt": "Is this prompt safe to send?"}],
            },
        },
        id="cursor",
    ),
    pytest.param(
        "antigravity",
        {
            "safety-gate": {
                "PreToolUse": [{"matcher": "run_command", "hooks": [{"command": "./scripts/safety-check.sh"}]}]
            },
            "reminder": {"PreInvocation": [{"type": "command", "command": "./scripts/reminder.sh", "timeout": 10}]},
        },
        id="antigravity",
    ),
]


# ---------------------------------------------------------------------------
# What the findings carry stays as it was
# ---------------------------------------------------------------------------


@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", ["", *sorted(AGENT_FILES)])
def test_handler_rules_are_not_structural_rules(dev_rules_dir: Path, agent: str) -> None:
    """The per-handler hook rules stay out of the structural family under every agent."""
    every_agent = {
        rule_id
        for name in ["", *AGENT_FILES]
        for rule_id, rule in load_rules(RunContext(), agent=name).items()
        if rule.slug in HANDLER_RULE_SLUGS
    }
    assert len(every_agent) == 18
    assert every_agent & structural_rule_ids(RunContext(), agent) == set()


# agent -> (main file, config file, config with a misspelled event, config with recognised events only);
# the main and config files match `AGENT_FILES`.
# The misspelled event holds two hooks, marked `typo1` and `typo2`; a recognised event sits beside it.
EVENT_CASES = {
    "claude": (
        "CLAUDE.md",
        ".claude/settings.json",
        '{\n  "hooks": {\n    "PreToolUse": [\n'
        '      {"matcher": "Bash", "hooks": [{"type": "command", "command": "ok"}]}\n'
        '    ],\n    "pretooluse": [\n      {"matcher": "Bash", "hooks": [\n'
        '        {"type": "command", "command": "typo1"},\n'
        '        {"type": "command", "command": "typo2"}\n      ]}\n    ]\n  }\n}\n',
        '{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "ok"}]}],'
        ' "PreSkillShellCommand": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "ok"}]}]}}',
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


def _event_findings(project: Path, files: list[Path], agent: str) -> list[LocalFinding]:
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
@pytest.mark.parametrize("agent", sorted(EVENT_CASES))
def test_misspelled_event_is_one_error_on_its_first_hook(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """A misspelled event beside a valid one gives one error, however many hooks sit under it."""
    body = EVENT_CASES[agent][2]
    project, files = _project(tmp_path, agent, body)
    rule_id = _event_rule_id(agent)
    hits = [f for f in _event_findings(project, files, agent) if f.rule == rule_id]
    assert [(f.line, f.severity) for f in hits] == [(_first_hook_line(body), "error")]


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", sorted(EVENT_CASES))
def test_two_misspelled_events_are_two_findings(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """Each distinct misspelled event is its own finding, each on its own first hook."""
    valid = {
        "claude": "PreToolUse",
        "cursor": "stop",
        "copilot": "preToolUse",
        "antigravity": "PostToolUse",
        "codex": "SessionStart",
    }[agent]
    body = EVENT_CASES[agent][2].replace(f'"{valid}"', f'"{valid}x"', 1)
    project, files = _project(tmp_path, agent, body)
    rule_id = _event_rule_id(agent)
    lines = sorted(f.line for f in _event_findings(project, files, agent) if f.rule == rule_id)
    typo_line = _first_hook_line(body)
    assert len(lines) == 2
    assert typo_line in lines
    assert lines[0] < typo_line


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", sorted(EVENT_CASES))
def test_event_finding_is_sent_as_an_error_entry(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """The rule is structural and its finding reaches the diagnostics request as a located error."""
    body = EVENT_CASES[agent][2]
    project, files = _project(tmp_path, agent, body)
    rule_id = _event_rule_id(agent)
    assert rule_id in structural_rule_ids(RunContext(), agent)
    inputs = AssembleInputs(
        m_findings=_event_findings(project, files, agent),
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
    assert sent == [((project / EVENT_CASES[agent][1]).as_posix(), _first_hook_line(body), "error")]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_codex_config_toml_misspelled_event_is_one_error(tmp_path: Path, dev_rules_dir: Path) -> None:
    """A misspelled event in a `config.toml` `[hooks]` table is one error on its first hook."""
    project, files = _project(tmp_path, "codex", CODEX_TOML, ".codex/config.toml")
    rule_id = _event_rule_id("codex")
    assert rule_id in structural_rule_ids(RunContext(), "codex")
    hits = [f for f in _event_findings(project, files, "codex") if f.rule == rule_id]
    assert [(f.line, f.severity) for f in hits] == [(7, "error")]


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("agent", sorted(EVENT_CASES))
def test_recognised_events_give_no_finding(tmp_path: Path, dev_rules_dir: Path, agent: str) -> None:
    """A config holding only recognised events draws no finding from the rule."""
    project, files = _project(tmp_path, agent, EVENT_CASES[agent][3])
    rule_id = _event_rule_id(agent)
    assert [f for f in _event_findings(project, files, agent) if f.rule == rule_id] == []


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_same_misspelled_event_under_two_named_hooks_is_two_findings(tmp_path: Path, dev_rules_dir: Path) -> None:
    """Antigravity names its hooks; the same misspelled event in two named hooks is reported in each."""
    body = (
        '{\n  "a": {\n    "posttooluse": [\n'
        '      {"matcher": "x", "hooks": [{"type": "command", "command": "typo1"}]}\n'
        '    ]\n  },\n  "b": {\n    "posttooluse": [\n'
        '      {"matcher": "x", "hooks": [{"type": "command", "command": "typo2"}]}\n'
        "    ]\n  }\n}\n"
    )
    project, files = _project(tmp_path, "antigravity", body)
    rule_id = _event_rule_id("antigravity")
    lines = sorted(f.line for f in _event_findings(project, files, "antigravity") if f.rule == rule_id)
    typo_lines = [i for i, text in enumerate(body.splitlines(), 1) if "typo" in text]
    assert lines == typo_lines
