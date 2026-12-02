"""An unreadable config file stops the run with one error naming the file and the problem."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config import config as config_mod

runner = CliRunner()
_BAD = "disabled_rules: [CORE:E:0003\n"


@pytest.fixture
def global_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A global config location under tmp, used by the reader and by `ails config`."""
    path = tmp_path / "home" / "config.yml"
    path.parent.mkdir()
    monkeypatch.setattr(config_mod, "get_global_config_path", lambda: path)
    monkeypatch.setattr("reporails_cli.interfaces.cli.config_command.get_global_config_path", lambda: path)
    return path


def _project(tmp_path: Path, name: str | None = None, body: str = _BAD) -> Path:
    root = tmp_path / "proj"
    (root / ".ails").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Project\n\nUse uv.\n", encoding="utf-8")
    if name:
        (root / ".ails" / name).write_text(body, encoding="utf-8")
    return root


_NOT_TEXT = {
    "exclude_dirs: [2024, archive]\n": "exclude_dirs: item 1 reads as the number 2024, not text; quote it",
    "exclude_dirs: [docs, 12:30, on, ~]\n": "exclude_dirs: item 2 reads as the number 750, not text; quote it",
    "exclude_dirs: [docs, 0755]\n": "exclude_dirs: item 2 reads as the number 493, not text; quote it",
    "disabled_rules: [CORE:E:0003, yes]\n": (
        "disabled_rules: item 2 reads as true/false (yes, no, on, off, true and false all do), not text; quote it"
    ),
    "exclude_dirs: [docs, .nan]\n": "exclude_dirs: item 2 reads as a special number (.nan or .inf), not text; quote it",
    "exclude_dirs: [.inf]\n": "exclude_dirs: item 1 reads as a special number (.nan or .inf), not text; quote it",
    "exclude_dirs: [a, [b]]\n": "exclude_dirs: item 2 is a nested list, not text",
    "exclude_dirs: [a, {b: c}]\n": "exclude_dirs: item 2 is a nested mapping, not text",
    "exclude_dirs:\n  - archive\n  -\n": "exclude_dirs: item 2 is empty; remove it",
    "packages: yes\n": "packages must be a list of text items",
    "agents: [claude]\n": "agents must be a mapping",
    "surfaces: {claude: 3}\n": "surfaces.claude must be a mapping",
}


_THRESHOLD = "rule_thresholds:\n  CORE:S:0001:\n    min_lines: {}\n"
_BAD_THRESHOLDS = {
    ".nan": "min_lines: reads as a special number (.nan or .inf), not a whole number",
    ".inf": "min_lines: reads as a special number (.nan or .inf), not a whole number",
    "ten": "min_lines: reads as the text 'ten', not a whole number",
    "true": "min_lines: reads as true/false (yes, no, on, off, true and false all do), not a whole number",
    "5.5": "min_lines: reads as the number 5.5, not a whole number",
    "": "min_lines: is empty; give a whole number",
}
