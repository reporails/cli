"""A rule that forbids something behind a gate reports the forbidden thing once, on its own line."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.lint.regex import run_checks
from reporails_cli.core.platform.config.run_context import RunContext
from tests.conftest import rules_from_checks

_RULES = Path(__file__).resolve().parents[2] / "framework" / "rules"

_HOOKS = [
    ("claude/hook-valid-event-types", "CLAUDE:S:0005", ".claude/settings.json", "PostToolUze", "PostToolUse"),
    ("cursor/hook-valid-event-types", "CURSOR:S:0002", ".cursor/hooks.json", "postToolUze", "postToolUse"),
    ("copilot/hook-valid-event-types", "COPILOT:S:0003", ".github/hooks/hooks.json", "PostToolUze", "PostToolUse"),
]


def _lines(rule_dir: str, rule: str, root: Path, rel: str) -> list[int]:
    findings = run_checks(
        rules_from_checks([_RULES / rule_dir / "checks.yml"]),
        root,
        instruction_files=[root / rel],
        git_ignored=None,
        expand_user=RunContext().expand_user,
    )
    return sorted(f.line for f in findings if f.rule == rule)


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _config(events: list[str]) -> str:
    body = ",\n".join(f'    "{e}": [{{"command": "x"}}]' for e in events)
    return '{\n  "version": 1,\n  "hooks": {\n' + body + "\n  }\n}\n"
