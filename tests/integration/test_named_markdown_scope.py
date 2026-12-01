"""The markdown a named target brings in gets the checks of what it is.

A named prompt no agent loads is checked on its own: no rule for path-scoped rule files and no
format-matched rule (the broken-link check) applies to it.
A named folder leaves out agent working copies and plan files.
A named file that imports another under `generic_scanning` brings the imported file into the run.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()

MAIN_FILE = "# Project\n\nRun `uv run pytest tests/` before every commit.\n"
# One deliberate content trigger: a sentence holding two instructions, which only the content stage (the rules that
# read the mapped sentences of a file) reports as `CORE:C:0058`. The dead link is what the link check would report.
CONTENT_RULE = "CORE:C:0058"
PROMPT = (
    "# Review notes\n\nRun `uv run pytest` and read the output before every commit.\n\nSee [the notes](notes.md).\n"
)
STYLE = "# Style\n\nUse four spaces for indentation in `src/`.\n"
PATH_RULES = {"CLAUDE:S:0012", "CORE:S:0038", "CURSOR:S:0001", "CORE:S:0026"}


def _project(root: Path, main: str = MAIN_FILE, config: str = "") -> Path:
    (root / ".git").mkdir(parents=True)
    (root / "CLAUDE.md").write_text(main, encoding="utf-8")
    if config:
        (root / ".ails").mkdir()
        (root / ".ails" / "config.yml").write_text(config, encoding="utf-8")
    return root


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _run(monkeypatch: pytest.MonkeyPatch, cwd: Path, *args: str) -> dict:
    monkeypatch.chdir(cwd)
    result = runner.invoke(app, ["check", *args, "-f", "json", "--offline"])
    return json.loads(result.stdout)


def _rules(data: dict, name: str) -> list[tuple[str, int, str]]:
    entry = data["files"].get(name, {"findings": []})
    return sorted((f["rule"], f["line"], f["severity"]) for f in entry["findings"])


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_named_prompt_gets_no_path_scoped_or_format_matched_rule_while_the_linked_file_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    named = _project(tmp_path / "named")
    _write(named / "prompts" / "review.md", PROMPT)
    linked = _project(
        tmp_path / "linked",
        main=MAIN_FILE + "\nSee [the review prompt](prompts/review.md).\n",
        config="generic_scanning: true\n",
    )
    _write(linked / "prompts" / "review.md", PROMPT)

    named_rules = _rules(_run(monkeypatch, named, "prompts/review.md"), "prompts/review.md")
    linked_rules = _rules(_run(monkeypatch, linked), "prompts/review.md")

    assert not {rule for rule, _, _ in named_rules} & PATH_RULES, named_rules
    assert not {rule for rule, _, _ in linked_rules} & PATH_RULES, linked_rules
    # The named file's content was checked: the content stage found its one trigger, never an empty finding list.
    # A standalone file gets no format-matched rule, so the broken-link check does not run on it;
    # the same file reached by a link is a referenced file: it gets the link check and no content-stage finding.
    assert [rule for rule, _, _ in named_rules] == [CONTENT_RULE], named_rules
    assert [rule for rule, _, _ in linked_rules] == ["CORE:S:0056"], linked_rules


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_named_agent_folder_leaves_out_worktrees_and_plans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path / "proj")
    _write(project / ".claude" / "rules" / "style.md", STYLE)
    _write(project / ".claude" / "worktrees" / "w1" / "README.md", PROMPT)
    _write(project / ".claude" / "worktrees" / "w1" / "docs" / "guide.md", PROMPT)
    _write(project / ".claude" / "plans" / "p.md", PROMPT)

    files = sorted(_run(monkeypatch, project, ".claude")["files"])

    assert not [f for f in files if f.startswith((".claude/worktrees/", ".claude/plans/"))], files


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_named_file_brings_in_the_file_it_imports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path / "proj", main=MAIN_FILE + "\n@docs/style.md\n", config="generic_scanning: true\n")
    _write(project / "docs" / "style.md", STYLE)

    whole = sorted(_run(monkeypatch, project)["files"])
    named = sorted(_run(monkeypatch, project, "CLAUDE.md")["files"])

    assert "docs/style.md" in whole, whole
    assert "docs/style.md" in named, named


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_another_agents_named_file_is_reported_not_checked_under_an_explicit_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = "# Copilot\n\nRun `npm test` before each commit.\n\nSee [guide](docs/missing-guide.md).\n"
    project = _project(tmp_path / "proj")
    _write(project / ".github" / "copilot-instructions.md", text)
    _write(project / "prompts" / "review.md", text)

    other = _run(monkeypatch, project, ".github/copilot-instructions.md", "--agent", "claude")
    prompt = _run(monkeypatch, project, "prompts/review.md", "--agent", "claude")

    # An agent loads the file, so it is no standalone file and `--agent claude` does not score it: it is
    # named in `not_evaluated` with the agent that loads it. A prompt no agent loads is checked on its own.
    assert other["not_evaluated"] == [
        {"kind": "file", "file": ".github/copilot-instructions.md", "reason": "other_agent", "agent": "copilot"}
    ], other
    assert other.get("capability_paths", []) == [] and other["files"] == {}, other
    assert prompt["capability_paths"] == ["prompts/review.md"], prompt
    assert prompt["not_evaluated"] == [], prompt
