"""A folder value the run cannot read is refused where it comes from, naming the flag or the setting."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config import config as config_mod
from reporails_cli.core.platform.config.config import get_project_config
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.interfaces.cli.main import app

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
def test_check_refuses_a_bad_exclude_dirs_flag(tmp_path: Path, global_path: Path) -> None:
    root = _project(tmp_path)
    result = runner.invoke(app, ["check", str(root), "--exclude-dirs", "docs/*"])
    assert result.exit_code == 2
    assert "--exclude-dirs" in result.output and "docs/*" in result.output and "--exclude-files" in result.output


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_check_shows_brackets_in_the_refusal_literally(tmp_path: Path, global_path: Path) -> None:
    result = runner.invoke(app, ["check", str(_project(tmp_path)), "--exclude-dirs", "[x]*"])
    assert result.exit_code == 2
    assert "'[x]*'" in result.output
