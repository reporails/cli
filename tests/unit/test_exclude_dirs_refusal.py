"""A folder value the run cannot read is refused where it comes from, naming the flag or the setting."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config import config as config_mod
from reporails_cli.core.platform.config.config import get_project_config
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.interfaces.cli.completion import complete_capability, complete_target_token
from reporails_cli.interfaces.cli.config_command import config_app
from reporails_cli.interfaces.cli.main import app
from tests.fake_models import no_models

runner = CliRunner()
_REFUSED = ["docs/*", "**/docs", "docs\\x", "../x", "a?b"]
_ACCEPTED = ["[slug]", "app/[id]", "./docs", "/docs", "docs/."]


@pytest.fixture
def global_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A global config location under tmp, used by the reader and by `ails config`."""
    path = tmp_path / "home" / "config.yml"
    path.parent.mkdir()
    monkeypatch.setattr(config_mod, "get_global_config_path", lambda: path)
    monkeypatch.setattr("reporails_cli.interfaces.cli.config_command.get_global_config_path", lambda: path)
    return path


def _project(tmp_path: Path, name: str | None = None, value: str = "docs/*") -> Path:
    root = tmp_path / "proj"
    (root / ".ails").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Project\n\nUse uv.\n", encoding="utf-8")
    if name:
        (root / ".ails" / name).write_text(f"exclude_dirs: ['{value}']\n", encoding="utf-8")
    return root


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize("name", ["config.yml", "config.local.yml"])
@pytest.mark.parametrize("value", _REFUSED)
def test_project_file_refuses_a_bad_folder_value(tmp_path: Path, global_path: Path, name: str, value: str) -> None:
    root = _project(tmp_path, name, value)
    with pytest.raises(ConfigUnreadableError) as raised:
        get_project_config(root)
    message = str(raised.value)
    assert str(root / ".ails" / name) in message
    assert "exclude_dirs" in message and value in message and "exclude_files" in message


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_global_file_refuses_a_bad_folder_value(tmp_path: Path, global_path: Path) -> None:
    global_path.write_text("exclude_dirs: ['docs/*']\n", encoding="utf-8")
    with pytest.raises(ConfigUnreadableError) as raised:
        get_project_config(_project(tmp_path))
    message = str(raised.value)
    assert str(global_path) in message and "exclude_dirs" in message and "docs/*" in message
    assert "exclude_files" in message


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize("value", _ACCEPTED)
def test_project_file_accepts_a_folder_value(tmp_path: Path, global_path: Path, value: str) -> None:
    root = _project(tmp_path, "config.yml", value)
    assert value in get_project_config(root).exclude_dirs


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_config_set_writes_bracketed_folder_values(tmp_path: Path, global_path: Path) -> None:
    root = _project(tmp_path)
    result = runner.invoke(config_app, ["set", "exclude_dirs", "docs,[slug]", "--path", str(root)])
    assert result.exit_code == 0
    assert get_project_config(root).exclude_dirs == ["docs", "[slug]"]


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_check_does_not_refuse_a_bracketed_exclude_dirs_flag(tmp_path: Path, global_path: Path) -> None:
    result = runner.invoke(app, ["check", str(_project(tmp_path)), "--exclude-dirs", "[slug]"])
    assert "Invalid value" not in result.output


@pytest.mark.unit
@pytest.mark.subsys_server
def test_mcp_validate_names_the_refused_setting(tmp_path: Path, global_path: Path) -> None:
    from reporails_cli.interfaces.mcp.server import _run_validate

    root = _project(tmp_path, "config.yml")
    payload = asyncio.run(_run_validate(str(root), True, None, root, no_models(), run=RunContext(git_check_ignore())))
    assert payload["error"] == "config_unreadable"
    message = str(payload["message"])
    assert "exclude_dirs" in message and "docs/*" in message


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_completion_offers_nothing_for_a_refused_config(
    tmp_path: Path, global_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(_project(tmp_path, "config.yml"))
    assert complete_capability("") == []
    assert complete_target_token("") == []
