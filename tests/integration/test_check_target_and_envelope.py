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


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_directory_target_scores_the_files_beneath_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`ails check .claude/skills` scores the skills, not an empty result."""
    project = _skills_project(tmp_path)
    exit_code, data = _json_run(monkeypatch, project, ".claude/skills")

    assert exit_code == 0, data
    assert set(data) >= ENVELOPE_KEYS, sorted(data)
    # `files` lists only the file(s) a finding attaches to — a project-wide
    # content check attaches its one finding to a single representative
    # file (content_checker.py: "A finding is emitted once per rule, not
    # per file"), so `files` is not a discovery-scope signal.
    # `capability_paths` is: it echoes every file the target resolved to,
    # scored or not, and is the field `test_check_single_file.py` already
    # reads for the same "which files did this target reach" question.
    assert sorted(data["capability_paths"]) == [
        ".claude/skills/alpha/SKILL.md",
        ".claude/skills/beta/SKILL.md",
    ], data["capability_paths"]
    assert data["stats"]["total_findings"] > 0


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_directory_target_matches_the_capability_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The path form and the capability form of the same set agree on the file set."""
    project = _skills_project(tmp_path)
    _, by_path = _json_run(monkeypatch, project, ".claude/skills")
    _, by_capability = _json_run(monkeypatch, project, "skills")

    assert sorted(by_path["files"]) == sorted(by_capability["files"])


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_directory_target_excludes_files_outside_the_subtree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A subtree target never scores the project's main file."""
    project = _skills_project(tmp_path)
    _, data = _json_run(monkeypatch, project, ".claude/skills")

    assert "CLAUDE.md" not in data["files"]


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_directory_target_strict_exits_1_on_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`--strict` on a directory with findings fails the build instead of passing green."""
    project = _skills_project(tmp_path)
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", ".claude/skills", "--strict", "-f", "json"])

    data = json.loads(result.output)
    assert data["stats"]["total_findings"] > 0, data
    assert result.exit_code == 1


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_trailing_slash_directory_target_behaves_the_same(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`.claude/skills/` resolves identically to `.claude/skills`."""
    project = _skills_project(tmp_path)
    _, bare = _json_run(monkeypatch, project, ".claude/skills")
    _, slashed = _json_run(monkeypatch, project, ".claude/skills/")

    assert sorted(bare["files"]) == sorted(slashed["files"])


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_single_file_target_still_scopes_to_that_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The single-file path stays narrowed to one file (regression guard)."""
    project = _skills_project(tmp_path)
    exit_code, data = _json_run(monkeypatch, project, ".claude/skills/alpha/SKILL.md")

    assert exit_code == 0, data
    assert list(data["files"]) == [".claude/skills/alpha/SKILL.md"] or data["files"] == {}
    assert data["capability_paths"] == [".claude/skills/alpha/SKILL.md"]


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_agent_config_dir_target_lists_every_surface_under_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`ails check .claude` scopes to every surface under it, not just a stray `.claude/CLAUDE.md`.

    `.claude/` is an agent directory, never a project root — whatever it contains. A
    misplaced `CLAUDE.md` inside it used to be enough for discovery anchored AT
    `.claude/` to return one file, so the "anchored pass found nothing" fallback never
    fired and every rule and skill underneath was silently dropped from the run.
    """
    project = _skills_project(tmp_path)
    (project / ".claude" / "rules").mkdir()
    (project / ".claude" / "rules" / "style.md").write_text(
        "# Style\n\nnever skip the tests, probably.\n", encoding="utf-8"
    )
    (project / ".claude" / "CLAUDE.md").write_text(
        "# Stray\n\nA misplaced main file inside the agent directory.\n", encoding="utf-8"
    )
    exit_code, data = _json_run(monkeypatch, project, ".claude")

    assert exit_code == 0, data
    assert sorted(data["capability_paths"]) == [
        ".claude/CLAUDE.md",
        ".claude/rules/style.md",
        ".claude/skills/alpha/SKILL.md",
        ".claude/skills/beta/SKILL.md",
    ], data["capability_paths"]


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_nested_ails_directory_run_from_it_is_its_own_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A subtree carrying `.ails/`, checked from its own folder, is the project root of that run.

    Its path keys are relative to IT, not to the enclosing project.
    """
    project = _skills_project(tmp_path)
    nested = project / "vendor" / "toolkit"
    (nested / ".ails").mkdir(parents=True)
    (nested / ".claude" / "skills" / "gamma").mkdir(parents=True)
    (nested / "CLAUDE.md").write_text("# Toolkit\n\nRoot guidance for the toolkit.\n", encoding="utf-8")
    (nested / ".claude" / "skills" / "gamma" / "SKILL.md").write_text(
        "---\nname: gamma\ndescription: Gamma skill\n---\n\n# Gamma\n\nmaybe do the gamma thing.\n",
        encoding="utf-8",
    )
    exit_code, data = _json_run(monkeypatch, nested)

    assert exit_code == 0, data
    assert sorted(data["files"]) == [".claude/skills/gamma/SKILL.md", "CLAUDE.md"], data["files"]


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_whole_project_run_still_scores_every_surface(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No target still means the whole project (regression guard for the re-root change)."""
    project = _skills_project(tmp_path)
    _, data = _json_run(monkeypatch, project)

    assert "CLAUDE.md" in data["files"]


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_directory_target_with_no_instruction_files_is_the_standard_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An in-project directory holding nothing scorable reports the ONE envelope, honestly empty."""
    project = _skills_project(tmp_path)
    (project / "docs").mkdir()
    (project / "docs" / "notes.txt").write_text("not an instruction file\n", encoding="utf-8")
    exit_code, data = _json_run(monkeypatch, project, "docs")

    assert exit_code == 0, data
    assert set(data) >= ENVELOPE_KEYS, sorted(data)
    assert data["files"] == {}
    assert "violations" not in data


# ---------------------------------------------------------------------------
# 2. One envelope
# ---------------------------------------------------------------------------


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_codex_config_only_project_is_the_standard_envelope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A project with only `.codex/config.toml` is honestly empty — in the SAME envelope."""
    project = tmp_path / "proj"
    (project / ".codex").mkdir(parents=True)
    (project / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
    exit_code, data = _json_run(monkeypatch, project, "--agent", "codex")

    assert exit_code == 0, data
    assert set(data) >= ENVELOPE_KEYS, sorted(data)
    assert "violations" not in data
    assert data["files"] == {}


# ---------------------------------------------------------------------------
# 3. `--format` validation
# ---------------------------------------------------------------------------


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_unknown_format_is_a_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An unknown `--format` exits 2 and names the formats that exist."""
    project = _skills_project(tmp_path)
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", "-f", "bogus"])

    assert result.exit_code == 2, result.output
    assert "bogus" in result.output
    for known in ("text", "json", "github"):
        assert known in result.output


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_retired_compact_format_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`-f compact` names a formatter deleted this release — it must not silently become text."""
    project = _skills_project(tmp_path)
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", "-f", "compact"])

    assert result.exit_code == 2, result.output


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_known_formats_are_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every dispatched format still runs."""
    project = _skills_project(tmp_path)
    monkeypatch.chdir(project)
    for fmt in ("text", "json", "github"):
        result = runner.invoke(app, ["check", "-f", fmt])
        assert result.exit_code == 0, (fmt, result.output)
