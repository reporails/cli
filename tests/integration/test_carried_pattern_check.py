"""A rule that replaces another rule runs the pattern checks it carries, under `ails check` and `ails test`.

The agent hook rules each replace `CORE:S:0027`, whose `has-hooks-key` check forbids hook event handlers outside
a `"hooks"` key. The carried check runs under the replacing rule's id: a settings file holding handlers outside
the key is flagged under that agent's hook rule, never under the replaced one, and one agent's finding never
hides another's. A settings file with no hook content is not flagged.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.e2e, pytest.mark.subsys_cli_ux]

BUNDLED_RULES = Path(__file__).resolve().parents[2] / "framework" / "rules"
CARRIED_CHECK = "CORE.S.0027.has-hooks-key"
CARRIED_MESSAGE = 'Hook event configuration found outside a "hooks" key'
REPLACED_RULE = "CORE:S:0027"
CLAUDE_HOOK_RULE = "CLAUDE:S:0005"
CODEX_HOOK_RULE = "CODEX:S:0003"

NO_HOOKS = '{"permissions": {"deny": ["Read(**/.env*)"]}}\n'
HOOKS_OUTSIDE_KEY = '{"Stop": [{"type": "command", "command": "echo stop"}]}\n'
NOTIFICATION_FLAT = '{"Notification": [{"type": "command", "command": "./notify.sh"}]}\n'
INNER_HOOKS_ONLY = '{"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./guard.sh"}]}]}\n'
STRING_ARRAY_NOTES = '{"permissions": {"allow": ["Bash(ls:*)"]}, "x-notes": {"Stop": ["do not stop early"]}}\n'
CURSOR_STOP_FLAT = '{"version": 1, "stop": [{"command": "./cleanup.sh"}]}\n'
CURSOR_HOOK_RULE = "CURSOR:S:0002"
VSCODE_LAUNCH = '{"launch": {"configurations": [{"type": "node", "request": "launch", "program": "a.js"}]}}\n'
VSCODE_MCP_INPUTS = '{"mcp": {"inputs": [{"type": "promptString", "id": "k", "description": "key"}]}}\n'
WITH_HOOKS = '{"hooks": {"Stop": [{"type": "command", "command": "echo stop"}]}}\n'


def _ails(tmp_path: Path, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    """The real `ails` binary of this environment, under a home of its own."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    ails = shutil.which("ails", path=str(Path(sys.executable).parent)) or "ails"
    return subprocess.run(
        [ails, *args], capture_output=True, text=True, env=env, cwd=cwd, check=False
    )  # fmt: skip


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _carried(tmp_path: Path, project: Path) -> tuple[set[tuple[str, str]], set[str]]:
    """What `ails check` reports for the carried check on `project`.

    Returns the `(file, rule)` of each finding of the carried check, and the rules of every finding.
    """
    result = _ails(tmp_path, "check", ".", "--offline", "-f", "json", cwd=project)
    payload = json.loads(result.stdout)
    findings = [(f, x) for f, v in payload["files"].items() for x in v["findings"]]
    carried = {(f, x["rule"]) for f, x in findings if x["message"] == CARRIED_MESSAGE}
    return carried, {x["rule"] for _, x in findings}


def test_a_settings_file_with_hooks_outside_the_key_is_flagged_under_the_claude_hook_rule(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    _write(project / "CLAUDE.md", "# Project\n\nRun `pytest` before every commit.\n")
    _write(project / ".claude" / "settings.json", HOOKS_OUTSIDE_KEY)
    _write(project / ".claude" / "settings.local.json", WITH_HOOKS)

    carried, rules = _carried(tmp_path, project)

    assert carried == {(".claude/settings.json", CLAUDE_HOOK_RULE)}
    assert REPLACED_RULE not in rules


def test_two_agents_each_keep_their_own_carried_finding(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    _write(project / "CLAUDE.md", "# Project\n\nRun `pytest` before every commit.\n")
    _write(project / ".claude" / "settings.json", HOOKS_OUTSIDE_KEY)
    _write(project / ".codex" / "hooks.json", HOOKS_OUTSIDE_KEY)
    _write(project / ".codex" / "config.toml", 'model = "gpt-5"\n')
    _write(project / "AGENTS.md", "# Project\n\nRun `pytest` before every commit.\n")

    carried, rules = _carried(tmp_path, project)

    assert (".claude/settings.json", CLAUDE_HOOK_RULE) in carried
    assert (".codex/hooks.json", CODEX_HOOK_RULE) in carried
    assert REPLACED_RULE not in rules


def test_a_settings_file_without_hook_content_is_not_flagged(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    _write(project / "CLAUDE.md", "# Project\n\nRun `pytest` before every commit.\n")
    _write(project / ".claude" / "settings.json", NO_HOOKS)

    carried, rules = _carried(tmp_path, project)

    assert carried == set()
    assert REPLACED_RULE not in rules


@pytest.mark.parametrize(
    ("relative", "text", "rule"),
    [
        (".claude/settings.json", NOTIFICATION_FLAT, CLAUDE_HOOK_RULE),
        (".claude/settings.json", INNER_HOOKS_ONLY, CLAUDE_HOOK_RULE),
        (".cursor/hooks.json", CURSOR_STOP_FLAT, CURSOR_HOOK_RULE),
    ],
)
def test_handlers_outside_a_hooks_key_are_flagged_whatever_their_event_name(
    tmp_path: Path, relative: str, text: str, rule: str
) -> None:
    project = tmp_path / "proj"
    _write(project / "CLAUDE.md", "# Project\n\nRun `pytest` before every commit.\n")
    _write(
        project / ".cursor" / "rules" / "main.mdc", "---\nalwaysApply: true\n---\n\nRun `pytest` before every commit.\n"
    )
    _write(project / relative, text)

    carried, rules = _carried(tmp_path, project)

    assert carried == {(relative, rule)}
    assert REPLACED_RULE not in rules


def test_a_string_array_beside_the_settings_is_not_hook_content(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    _write(project / "CLAUDE.md", "# Project\n\nRun `pytest` before every commit.\n")
    _write(project / ".claude" / "settings.json", STRING_ARRAY_NOTES)

    carried, _ = _carried(tmp_path, project)

    assert carried == set()


@pytest.mark.parametrize("text", [VSCODE_LAUNCH, VSCODE_MCP_INPUTS])
def test_editor_settings_holding_typed_object_lists_are_not_hook_content(tmp_path: Path, text: str) -> None:
    project = tmp_path / "proj"
    _write(project / ".github" / "copilot-instructions.md", "# Project\n\nRun `pytest` before every commit.\n")
    _write(project / ".vscode" / "settings.json", text)

    carried, rules = _carried(tmp_path, project)

    assert carried == set()
    assert "COPILOT:S:0003" not in rules


@pytest.mark.requires_model
def test_ails_test_runs_the_carried_check_against_the_rules_fixtures(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(BUNDLED_RULES, rules)
    cases = rules / "claude" / "hook-valid-event-types" / "tests" / "cases"
    shutil.rmtree(cases, ignore_errors=True)
    _write(cases / "fail-hooks-outside-key" / ".claude" / "settings.json", HOOKS_OUTSIDE_KEY)

    result = _ails(tmp_path, "test", "-r", CLAUDE_HOOK_RULE, "--rules-root", str(rules), "-f", "json", cwd=tmp_path)

    rule = json.loads(result.stdout)["rules"][0]
    runs = {run["fixture"]: run for run in rule["check_runs"] if run["check_id"] == CARRIED_CHECK}
    assert rule["status"] == "passed"
    assert runs["pass"]["message"] == "0 finding(s)"
    assert runs["case fail-hooks-outside-key"]["message"] == "1 finding(s)"
