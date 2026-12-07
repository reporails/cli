"""The shipped hook handler rules, run the way a project check runs them.

Each test writes one agent's hook config into a project, runs the local rule pass
over it, and reads the findings the four per-handler rule families report: a command
handler needs a command, a handler's type is one the agent runs, a prompt handler
needs a prompt, and a command uses the agent's project-directory form.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.lint.rule_runner import run_m_probes
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.rules.registry import load_rules, structural_rule_ids

pytestmark = pytest.mark.module(
    "src/reporails_cli/core/lint/rule_runner.py",
    "src/reporails_cli/core/platform/rules/registry.py",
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
