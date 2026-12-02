"""Integration coverage for `ails rules list` (with repeatable `--capability`)."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config.config import get_rules_path
from reporails_cli.interfaces.cli.main import app

_runner = CliRunner()

requires_rules = pytest.mark.skipif(
    not (get_rules_path() / "core").exists(),
    reason="Rules framework not installed",
)


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _run(*args: str) -> tuple[int, str, str]:
    # Force a wide, color-free render so help/option tokens (e.g. `--capability`)
    # are not split by ANSI styling or column wrapping — CI runners set FORCE_COLOR
    # and a narrow terminal width, which broke literal substring assertions.
    env = {**os.environ, "COLUMNS": "200", "NO_COLOR": "1"}
    # Decode as UTF-8 to match the CLI's UTF-8 output. Without this, text=True
    # decodes with the OS locale (cp1252 on Windows), which cannot decode the
    # rich help panel's box-drawing glyphs — the reader thread dies and
    # proc.stdout comes back None.
    proc = subprocess.run(["ails", *args], capture_output=True, text=True, encoding="utf-8", check=False, env=env)
    return proc.returncode, _ANSI_RE.sub("", proc.stdout or ""), _ANSI_RE.sub("", proc.stderr or "")


@pytest.mark.integration
@pytest.mark.subsys_lint
@requires_rules
def test_targeted_check_skips_project_shape_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A targeted (file-scoped) run must not fire CORE:S:0010; a whole-project scan still does."""
    proj = tmp_path / "single"
    proj.mkdir()
    (proj / "AGENTS.md").write_text("# Solo\n\nThe only instruction file.\n")
    monkeypatch.chdir(proj)

    whole = _runner.invoke(app, ["check", "-f", "json"])
    assert whole.exit_code == 0
    assert "CORE:S:0010" in whole.output  # whole-project scan enforces the ≥2-file shape

    targeted = _runner.invoke(app, ["check", "AGENTS.md", "-f", "json"])
    assert targeted.exit_code == 0
    assert "CORE:S:0010" not in targeted.output  # narrowed subset must not misfire
