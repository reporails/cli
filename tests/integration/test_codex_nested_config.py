"""A `.codex/config.toml` or `.codex/hooks.json` in a subfolder is checked, as Codex reads it from that folder.

Codex loads every `.codex/config.toml` from the project root down to its working folder, so a file in a
subfolder is classified and the Codex rules judge it. A nested file overrides a few keys of the root file,
so the access-policy rule reads the root file alone.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()

AGENTS_MD = "# Project\n\nRun `uv run pytest` before committing.\nKeep modules under 300 lines.\n"
BROKEN_HOOKS = '[[hooks.Stopp]]\n[[hooks.Stopp.hooks]]\ntype = "command"\n'
ACCESS_POLICY = 'approval_policy = "on-request"\n'
NESTED_CONFIG = "pkg/app/.codex/config.toml"
NESTED_HOOKS = "svc/.codex/hooks.json"


def _write(project: Path, rel: str, text: str) -> None:
    path = project / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _rules_by_file(monkeypatch: pytest.MonkeyPatch, project: Path) -> dict[str, list[str]]:
    monkeypatch.setenv("AILS_OFFLINE", "1")
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", ".", "--agent", "codex", "-f", "json"])
    assert result.exit_code == 0, result.output
    files = json.loads(result.stdout).get("files") or {}
    return {name: [f["rule"] for f in body["findings"]] for name, body in files.items()}


def _config_count_line(monkeypatch: pytest.MonkeyPatch, project: Path) -> str:
    """The text report's `capabilities:` scope line: a clean file is in no finding list, so the count
    of classified configs is how a run shows a file was classified."""
    monkeypatch.setenv("AILS_OFFLINE", "1")
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", ".", "--agent", "codex"])
    assert result.exit_code == 0, result.output
    return next(line.strip() for line in result.output.splitlines() if "capabilities:" in line)


def _project(root: Path, root_config: str = ACCESS_POLICY) -> Path:
    (root / ".git").mkdir()
    _write(root, "AGENTS.md", AGENTS_MD)
    _write(root, ".codex/config.toml", root_config)
    return root


@pytest.mark.e2e
@pytest.mark.subsys_classify
def test_nested_config_and_hooks_are_listed_and_judged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    _write(tmp_path, NESTED_CONFIG, BROKEN_HOOKS)
    _write(tmp_path, NESTED_HOOKS, '{"hooks": {"Stopp": [{"hooks": [{"type": "command"}]}]}}\n')

    rules = _rules_by_file(monkeypatch, tmp_path)

    assert {"CODEX:S:0003", "CODEX:S:0005"} <= set(rules[NESTED_CONFIG])
    assert {"CODEX:S:0003", "CODEX:S:0005"} <= set(rules[NESTED_HOOKS])


@pytest.mark.e2e
@pytest.mark.requires_model
@pytest.mark.subsys_classify
def test_nested_override_file_gets_no_access_policy_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    _write(tmp_path, NESTED_CONFIG, 'model = "gpt-5"\n')

    rules = _rules_by_file(monkeypatch, tmp_path)

    assert "2 configs" in _config_count_line(monkeypatch, tmp_path)  # root + the override file are both classified
    assert NESTED_CONFIG not in rules  # no rule at all fires on it


@pytest.mark.e2e
@pytest.mark.requires_model
@pytest.mark.subsys_classify
def test_root_config_without_access_policy_still_gets_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path, root_config='model = "gpt-5"\n')
    _write(tmp_path, NESTED_CONFIG, 'model = "gpt-5"\n')

    rules = _rules_by_file(monkeypatch, tmp_path)

    assert "CODEX:G:0001" in rules[".codex/config.toml"]
    assert "2 configs" in _config_count_line(monkeypatch, tmp_path)
    assert "CODEX:G:0001" not in rules.get(NESTED_CONFIG, [])


@pytest.mark.e2e
@pytest.mark.subsys_classify
def test_nested_config_gets_the_shared_hook_rules_as_the_root_one_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt_hook = '[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "prompt"\n'
    _project(tmp_path, root_config=ACCESS_POLICY + prompt_hook)
    _write(tmp_path, NESTED_CONFIG, prompt_hook)

    rules = _rules_by_file(monkeypatch, tmp_path)

    assert "CORE:S:0030" in rules[".codex/config.toml"]
    assert "CORE:S:0030" in rules[NESTED_CONFIG]


@pytest.mark.e2e
@pytest.mark.subsys_classify
def test_config_in_an_excluded_folder_is_not_classified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    _write(tmp_path, "node_modules/x/.codex/config.toml", BROKEN_HOOKS)

    rules = _rules_by_file(monkeypatch, tmp_path)

    assert not [name for name in rules if name.startswith("node_modules/")]


def _autodetect(monkeypatch: pytest.MonkeyPatch, project: Path) -> dict:
    """An `ails check` with no `--agent`: the agent comes from the files found."""
    monkeypatch.setenv("AILS_OFFLINE", "1")
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", ".", "-f", "json"])
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


@pytest.mark.e2e
@pytest.mark.subsys_classify
def test_root_hooks_json_alone_marks_the_project_as_codex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "AGENTS.md", AGENTS_MD)
    _write(tmp_path, ".codex/hooks.json", '{"hooks": {}}\n')

    report = _autodetect(monkeypatch, tmp_path)

    assert ".codex/hooks.json" in report["files"]
    assert report["level"] == "L6"


@pytest.mark.e2e
@pytest.mark.subsys_classify
def test_subfolder_only_hooks_json_is_still_listed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "AGENTS.md", AGENTS_MD)
    _write(tmp_path, NESTED_HOOKS, '{"hooks": {"Stopp": [{"hooks": [{"type": "command"}]}]}}\n')

    rules = _rules_by_file(monkeypatch, tmp_path)

    assert NESTED_HOOKS in rules
