"""`ails check` target resolution and the single machine envelope.

Three contracts, all previously broken and all reachable from one `ails check` run:

1. A **directory** positional (`ails check .claude/skills`) scores the instruction
   files beneath it. It used to re-root discovery AT that directory, so a subtree
   that is not itself a project root (`.claude/skills`, `.claude/agents`) resolved
   to zero files and reported the empty result at exit 0 — `--strict` stayed green
   on a CI job scoped to a subdirectory.
2. A run with **nothing in scope** (empty project, agent-filtered-to-nothing,
   config-only project) emits the SAME top-level JSON shape as a normal run —
   `offline` / `tier` / `quality` / `level` / `files` / `stats` / `server_error` —
   instead of a second, incompatible `{"violations": [], "score": 0, "level": "L0"}`
   envelope a machine consumer had to branch on.
3. An unknown `--format` is a usage error (exit 2) naming the formats that exist,
   instead of silently rendering the human scorecard at exit 0.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()

# The top-level keys every machine consumer reads — the GitHub Action's
# `action/parse_result.py` reads `quality` / `level` / `stats` / `server_error` / `files`.
ENVELOPE_KEYS = {"offline", "server_error", "tier", "quality", "level", "files", "stats"}


def _skills_project(tmp_path: Path) -> Path:
    """A claude project with a main file and two skills under `.claude/skills/`."""
    project = tmp_path / "proj"
    (project / ".claude" / "skills" / "alpha").mkdir(parents=True)
    (project / ".claude" / "skills" / "beta").mkdir(parents=True)
    (project / "CLAUDE.md").write_text("# Project\n\nGuidance for agents in this repository.\n", encoding="utf-8")
    (project / ".claude" / "skills" / "alpha" / "SKILL.md").write_text(
        "---\nname: alpha\ndescription: Alpha skill\n---\n\n# Alpha\n\n"
        "you should probably try to use the alpha tool when it seems right.\n",
        encoding="utf-8",
    )
    (project / ".claude" / "skills" / "beta" / "SKILL.md").write_text(
        "---\nname: beta\ndescription: Beta skill\n---\n\n# Beta\n\n"
        "maybe run the beta thing, it might work sometimes.\n",
        encoding="utf-8",
    )
    return project


def _json_run(monkeypatch: pytest.MonkeyPatch, project: Path, *args: str) -> tuple[int, dict]:
    """Run `ails check` from inside `project` and parse its JSON stdout."""
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", *args, "-f", "json"])
    return result.exit_code, json.loads(result.output)


# ---------------------------------------------------------------------------
# 1. Directory target
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 2. One envelope
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 3. `--format` validation
# ---------------------------------------------------------------------------


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_known_formats_are_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every dispatched format still runs."""
    project = _skills_project(tmp_path)
    monkeypatch.chdir(project)
    for fmt in ("text", "json", "github"):
        result = runner.invoke(app, ["check", "-f", fmt])
        assert result.exit_code == 0, (fmt, result.output)
