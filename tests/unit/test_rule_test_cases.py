"""`ails test` runs the named fixture cases under a rule's `tests/cases/` directory."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _model_fetch_step_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """The rules here use only mechanical checks, so no file is mapped and no model is read."""
    monkeypatch.setattr("reporails_cli.interfaces.cli.check_support._ensure_model_or_exit", lambda _run: True)


CHECKS = "checks:\n- id: CORE.S.9998.size\n  type: mechanical\n  check: line_count\n  args: {max: 5}\n"
SHORT = "# P\n\n## Commands\n\n- Run `make test`.\n"
LONG = "x\n" * 20


def _root(tmp_path: Path) -> Path:
    root = tmp_path / "rules"
    claude = root / "claude"
    claude.mkdir(parents=True)
    (claude / "config.yml").write_text(
        "agent: claude\nprefix: CLAUDE\nfile_types:\n  main:\n    patterns: [CLAUDE.md]\n    scope: root\n",
        encoding="utf-8",
    )
    return root


def _rule(root: Path, slug: str = "demo", rule_id: str = "CORE:S:9998", *, base: bool = True) -> Path:
    rule_dir = root / "core" / slug
    rule_dir.mkdir(parents=True)
    (rule_dir / "rule.md").write_text(
        f"---\nid: {rule_id}\nslug: {slug}\ntitle: Demo\ncategory: structure\ntype: mechanical\n"
        "severity: low\nmatch: {format: freeform}\n---\n\n# Demo\n\nText.\n",
        encoding="utf-8",
    )
    (rule_dir / "checks.yml").write_text(CHECKS.replace("9998", rule_id.rsplit(":", 1)[1]), encoding="utf-8")
    if base:
        _case(rule_dir, "pass", SHORT, cases=False)
        _case(rule_dir, "fail", LONG, cases=False)
    return rule_dir


def _case(rule_dir: Path, name: str, body: str, *, cases: bool = True) -> None:
    d = rule_dir / "tests" / ("cases" if cases else "") / name
    d.mkdir(parents=True)
    (d / "CLAUDE.md").write_text(body, encoding="utf-8")


def _run(root: Path, *extra: str):
    return runner.invoke(app, ["test", "--rules-root", str(root), *extra])


_REPO = Path(__file__).resolve().parents[2]
_SOURCE_FIXTURES = [
    "framework/rules/claude/path-scope-declared/tests/pass/src/main.py",
    "framework/rules/copilot/path-scope-declared/tests/pass/src/main.py",
    "framework/rules/cursor/path-scope-declared/tests/pass/src/main.ts",
]
