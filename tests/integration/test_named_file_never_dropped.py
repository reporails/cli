"""A file named on the command line is never dropped silently, and every invocation shape agrees.

Each named path is checked (in the run's checked set) or reported in `not_evaluated` with its reason; a
missing path is a loud error. The same named file gets the same outcome from `ails check <file>`,
`ails check <file> <other>`, MCP `validate` with `path` and MCP `validate` with `targets`.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest import mock

import pytest
from typer.testing import CliRunner

from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.pipeline.mapping import discover_scope
from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import NamedPaths
from reporails_cli.interfaces.cli.main import app
from reporails_cli.interfaces.mcp import server
from tests.fake_models import no_models

runner = CliRunner()

COPILOT = ".github/copilot-instructions.md"
PROMPT = "prompts/review.md"
LINK = "docs/copy.md"
OTHER_AGENT = ("not_evaluated", "other_agent", "copilot")
# The one deliberate trigger of `PROMPT`: a sentence holding two instructions. Only the content stage, the rules that
# read the mapped sentences of a file, reports it, so a prompt carrying it was checked by that stage.
CONTENT_RULE = "CORE:C:0058"


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "proj"
    (root / ".git").mkdir(parents=True)
    (root / ".github").mkdir()
    (root / "prompts").mkdir()
    (root / ".ails").mkdir()
    (root / ".ails" / "config.yml").write_text("default_agent: claude\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text(
        "# Project\n\nRun `uv run pytest` before every commit.\n\nNEVER edit files under `dist/`.\n", encoding="utf-8"
    )
    (root / COPILOT).write_text(
        "# Copilot\n\nRun `npm test` before each commit.\n\nSee [guide](docs/missing-guide.md).\n", encoding="utf-8"
    )
    (root / PROMPT).write_text(
        "# Review notes\n\nRun `uv run pytest` and read the output before every commit.\n", encoding="utf-8"
    )
    (root / "notes.txt").write_text("NEVER edit files under `dist/`.\n", encoding="utf-8")
    monkeypatch.chdir(root)
    return root


def _cli(*args: str) -> dict:
    result = runner.invoke(app, ["check", *args, "-f", "json", "--offline"])
    return json.loads(result.stdout)


def _mcp(project: Path, path: str, targets: list[str] | None = None) -> dict:
    server.validate_states.clear()
    with (
        mock.patch.object(server, "unserved_or_model_not_ready_error", lambda _run: None),
        mock.patch("reporails_cli.core.platform.adapters.api_client.AilsClient.lint", lambda self, *a, **k: None),
    ):
        return asyncio.run(
            server._run_validate(path, True, targets, project, no_models(), run=RunContext(git_check_ignore()))
        )


def _outcome(payload: dict, name: str) -> tuple:
    """What a run did with the named file: its `not_evaluated` row, else the rules it was checked with, else
    `("missing",)`: a file in neither place was dropped, and is never read as checked with no finding."""
    for row in payload["not_evaluated"]:
        if row.get("file") == name:
            return ("not_evaluated", row["reason"], row.get("agent", ""))
    if name not in payload["files"]:
        return ("missing",)
    findings = payload["files"][name]["findings"]
    return ("checked", tuple(sorted((f["rule"], f["line"]) for f in findings)))


def _accounted(payload: dict, name: str) -> bool:
    checked = {*payload.get("capability_paths", ()), *payload["files"], *payload["file_scores"]}
    return name in checked or any(row.get("file") == name for row in payload["not_evaluated"])


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_each_named_path_is_checked_or_reported_with_a_reason(project: Path) -> None:
    named = [COPILOT, PROMPT, "notes.txt"]

    payload = _cli(*named, "--agent", "claude")

    assert [name for name in named if not _accounted(payload, name)] == []
    assert _outcome(payload, COPILOT) == OTHER_AGENT
    assert PROMPT in payload["capability_paths"]
    assert CONTENT_RULE in _rules(payload, PROMPT), (
        f"{PROMPT} was named but its content was not checked: {payload['files']}"
    )
    assert {"kind": "file", "file": "notes.txt", "reason": "not_markdown"} in payload["not_evaluated"]


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_a_missing_named_path_is_a_loud_error(project: Path) -> None:
    result = runner.invoke(app, ["check", PROMPT, "missing.md", "-f", "json", "--offline"])

    assert result.exit_code == 2
    assert "missing.md" in result.output.replace("\n", "")


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_another_agents_file_is_named_in_the_text_notice(project: Path) -> None:
    result = runner.invoke(app, ["check", COPILOT, "--agent", "claude", "--offline"])

    assert f"{COPILOT} not checked: loaded by GitHub Copilot; check it with --agent copilot" in result.output


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_the_same_named_file_gets_the_same_outcome_in_every_invocation_shape(project: Path) -> None:
    copilot_shapes = {
        "cli single": _outcome(_cli(COPILOT), COPILOT),
        "cli batch": _outcome(_cli(COPILOT, PROMPT), COPILOT),
        "mcp path": _outcome(_mcp(project, str(project / COPILOT)), COPILOT),
        "mcp targets": _outcome(_mcp(project, str(project), [COPILOT]), COPILOT),
    }
    prompt_shapes = {
        "cli single": _outcome(_cli(PROMPT), PROMPT),
        "cli batch": _outcome(_cli(PROMPT, COPILOT), PROMPT),
        "mcp path": _outcome(_mcp(project, str(project / PROMPT)), PROMPT),
        "mcp targets": _outcome(_mcp(project, str(project), [PROMPT]), PROMPT),
    }

    assert set(copilot_shapes.values()) == {OTHER_AGENT}, copilot_shapes
    assert len(set(prompt_shapes.values())) == 1, prompt_shapes
    [outcome] = set(prompt_shapes.values())
    assert outcome[0] == "checked", f"{PROMPT} was dropped by a shape: {prompt_shapes}"
    assert CONTENT_RULE in [rule for rule, _ in outcome[1]], f"{PROMPT} carries no {CONTENT_RULE} finding: {outcome}"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_every_shape_reads_one_class_for_the_prompt_and_none_for_the_other_agents_file(project: Path) -> None:
    named = frozenset({safe_resolve(project / COPILOT), safe_resolve(project / PROMPT)})

    scope = discover_scope(RunContext(), project, "claude", None, None, named=NamedPaths(named), narrowed=True)

    classes = {cf.path.relative_to(safe_resolve(project)).as_posix(): cf.file_type for cf in scope.exclusions.unlisted}
    assert classes == {PROMPT: "standalone"}


def _linked(project: Path, *, pinned: bool) -> Path:
    """`docs/copy.md` linked to the copilot file, the project pinned to claude or not."""
    (project / "docs").mkdir()
    (project / LINK).symlink_to(Path("..") / COPILOT)
    if not pinned:
        (project / ".ails" / "config.yml").unlink()
    return project


def _link_shape(project: Path, shape: str) -> dict[str, object]:
    return {
        "cli single": lambda: _cli(LINK),
        "cli batch": lambda: _cli("CLAUDE.md", LINK),
        "mcp path": lambda: _mcp(project, str(project / LINK)),
        "mcp targets": lambda: _mcp(project, str(project), [LINK]),
    }[shape]()


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
@pytest.mark.parametrize("shape", ["cli single", "cli batch", "mcp path", "mcp targets"])
@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "unpinned"])
def test_a_link_to_another_agents_file_gets_the_outcome_of_that_file(project: Path, pinned: bool, shape: str) -> None:
    _linked(project, pinned=pinned)
    direct = _outcome(_cli(COPILOT), COPILOT)

    payload = _link_shape(project, shape)

    assert direct == (OTHER_AGENT if pinned else direct)
    # Not checked: reported under the name typed. Checked: it is the file the link points to that is checked.
    assert _outcome(payload, LINK if pinned else COPILOT) == direct
    assert "." not in payload["files"]


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_a_non_markdown_file_another_agent_loads_is_reported_the_same_on_cli_and_mcp_path(project: Path) -> None:
    (project / ".cursor").mkdir()
    (project / ".cursor" / "mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
    cursor = ("not_evaluated", "other_agent", "cursor")

    assert _outcome(_cli(".cursor/mcp.json"), ".cursor/mcp.json") == cursor
    assert _outcome(_mcp(project, str(project / ".cursor" / "mcp.json")), ".cursor/mcp.json") == cursor


def _rules(payload: dict, name: str) -> list[str]:
    return sorted(f["rule"] for f in payload["files"].get(name, {"findings": []})["findings"])


@pytest.fixture
def referencing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A claude project, `generic_scanning` on, whose CLAUDE.md links a prompt no agent's file types claim."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "proj"
    (root / ".ails").mkdir(parents=True)
    (root / "prompts").mkdir()
    (root / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text(
        "# Project\n\nUse `uv run pytest tests/` for every test run in this repository.\n\n"
        f"Read [the review prompt]({PROMPT}) before each review.\n",
        encoding="utf-8",
    )
    (root / PROMPT).write_text(
        "# Notes\n\nRun `uv run ruff check src/` before every commit in this repository.\n", encoding="utf-8"
    )
    monkeypatch.chdir(root)
    return root


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_a_file_a_capability_target_lists_is_checked_alike_on_cli_and_mcp_targets(referencing: Path) -> None:
    cli = _cli("main", "referenced")
    mcp = _mcp(referencing, str(referencing), ["main", "referenced"])

    assert cli["files"] and mcp["files"], "a run that reports no file compares nothing"
    assert {name: _rules(mcp, name) for name in mcp["files"]} == {name: _rules(cli, name) for name in cli["files"]}


@pytest.fixture
def linked_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A claude and codex project whose CLAUDE.md links to AGENTS.md, with one more markdown file."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "proj"
    for folder in (".claude", ".codex", "docs"):
        (root / folder).mkdir(parents=True)
    (root / ".claude" / "settings.json").write_text("{}\n", encoding="utf-8")
    (root / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
    (root / "AGENTS.md").write_text(
        "# Project\n\nUse `uv run pytest tests/` for every test run in this repository.\n", encoding="utf-8"
    )
    (root / "CLAUDE.md").symlink_to("AGENTS.md")
    (root / "docs" / "x.md").write_text(
        "# Notes\n\nRun `uv run ruff check src/` before every commit in this repository.\n", encoding="utf-8"
    )
    monkeypatch.chdir(root)
    return root


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_a_listed_link_named_beside_another_file_is_checked_as_a_run_naming_only_it(linked_main: Path) -> None:
    single = _cli("CLAUDE.md")
    batch = _cli("CLAUDE.md", "docs/x.md")

    assert "AGENTS.md" not in batch["files"]
    assert _rules(batch, "CLAUDE.md") == _rules(single, "CLAUDE.md") != []


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
@pytest.mark.parametrize("shape", ["cli whole project", "mcp project", "mcp named link"])
def test_a_link_whose_name_sorts_before_its_file_reports_under_the_file(project: Path, shape: str) -> None:
    rules = project / ".claude" / "rules"
    rules.mkdir(parents=True)
    (rules / "api.md").write_text(
        '---\npaths: ["nope/**/*.py"]\n---\n\n# API rules\n\nUse `httpx` for every outbound call.\n'
        "See [the guide](../../docs/missing.md).\n",
        encoding="utf-8",
    )
    (rules / "api-copy.md").symlink_to("api.md")

    if shape == "cli whole project":
        payload = _cli(".")
    else:
        payload = _mcp(project, str(rules / "api-copy.md" if shape == "mcp named link" else project))

    assert ".claude/rules/api-copy.md" not in payload["files"]
    assert _rules(payload, ".claude/rules/api.md").count("CORE:S:0056") == 1
    assert _rules(payload, ".claude/rules/api.md").count("CLAUDE:S:0012") == 1


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
@pytest.mark.parametrize("link", [False, True], ids=["plain", "link"])
def test_a_user_level_rule_file_named_from_a_project_is_checked(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link: bool
) -> None:
    style_text = (
        "# Style\n\nUse ruff format on every changed Python file.\n\n"
        "See [guide](missing-guide.md).\n\nNEVER push directly to main.\n"
    )
    rules = tmp_path / "home" / ".claude" / "rules"
    rules.mkdir(parents=True)
    style = rules / "style.md"
    if link:
        (tmp_path / "dotfiles").mkdir()
        (tmp_path / "dotfiles" / "style.md").write_text(style_text, encoding="utf-8")
        style.symlink_to(tmp_path / "dotfiles" / "style.md")
    else:
        style.write_text(style_text, encoding="utf-8")

    payload = _cli(str(style))

    found = {f["rule"] for f in payload["files"]["rules/style.md"]["findings"]}
    assert {"CORE:S:0056", "CORE:E:0006"} <= found
    assert payload["stats"]["client_check_count"] >= 1
