"""An unreadable config file stops the run with one error naming the file and the problem."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config import config as config_mod
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.interfaces.cli.main import app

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


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize("name", ["config.yml", "config.local.yml"])
def test_check_stops_on_an_unreadable_project_file(tmp_path: Path, global_path: Path, name: str) -> None:
    root = _project(tmp_path, name)
    result = runner.invoke(app, ["check", str(root)])
    assert result.exit_code == 2
    assert f"Error: {root / '.ails' / name}" in result.output
    assert "line 2" in result.output or "line 1" in result.output
    assert "Traceback" not in result.output


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_check_stops_on_an_unreadable_global_file(tmp_path: Path, global_path: Path) -> None:
    global_path.write_text(_BAD, encoding="utf-8")
    result = runner.invoke(app, ["check", str(_project(tmp_path))])
    assert result.exit_code == 2
    assert f"Error: {global_path}" in result.output
    assert "line" in result.output


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_a_tab_before_an_inline_comment_gets_one_outcome_from_check_and_config(
    tmp_path: Path, global_path: Path
) -> None:
    root = _project(tmp_path, "config.yml", "exclude_dirs: [vendor]\t# keep vendored code out\n")
    checked = runner.invoke(app, ["check", str(root)])
    read = runner.invoke(app, ["config", "get", "exclude_dirs", "--path", str(root)])
    assert (checked.exit_code == 2) == (read.exit_code == 2)
    if read.exit_code == 2:
        assert read.output.strip().startswith("Error:") and "Error:" in checked.output
    else:
        assert "vendor" in read.output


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


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_check_stops_on_a_non_text_setting(tmp_path: Path, global_path: Path) -> None:
    root = _project(tmp_path, "config.yml", "exclude_dirs: [2024, archive]\n")
    result = runner.invoke(app, ["check", str(root)])
    assert result.exit_code == 2
    assert (
        f"Error: {root / '.ails' / 'config.yml'}: exclude_dirs: item 1 reads as the number 2024, not text; quote it"
        in result.output
    )


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_config_set_replaces_a_setting_of_the_wrong_shape_and_the_file_then_reads_clean(
    tmp_path: Path, global_path: Path
) -> None:
    root = _project(tmp_path, "config.yml", "exclude_dirs: [2024]\n")
    target = root / ".ails" / "config.yml"
    assert runner.invoke(app, ["check", str(root)]).exit_code == 2
    result = runner.invoke(app, ["config", "set", "exclude_dirs", "2024", "--path", str(root)])
    assert result.exit_code == 0, result.output
    assert config_mod.read_config_file(target)["exclude_dirs"] == ["2024"]
    assert config_mod.get_project_config(root).exclude_dirs == ["2024"]


_THRESHOLD = "rule_thresholds:\n  CORE:S:0001:\n    min_lines: {}\n"
_BAD_THRESHOLDS = {
    ".nan": "min_lines: reads as a special number (.nan or .inf), not a whole number",
    ".inf": "min_lines: reads as a special number (.nan or .inf), not a whole number",
    "ten": "min_lines: reads as the text 'ten', not a whole number",
    "true": "min_lines: reads as true/false (yes, no, on, off, true and false all do), not a whole number",
    "5.5": "min_lines: reads as the number 5.5, not a whole number",
    "": "min_lines: is empty; give a whole number",
}


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(("written", "problem"), _BAD_THRESHOLDS.items(), ids=list(_BAD_THRESHOLDS))
def test_a_threshold_that_is_not_a_whole_number_is_unreadable(
    tmp_path: Path, global_path: Path, written: str, problem: str
) -> None:
    root = _project(tmp_path, "config.yml", _THRESHOLD.format(written))
    with pytest.raises(ConfigUnreadableError) as raised:
        config_mod.get_project_config(root)
    expected = f"{root / '.ails' / 'config.yml'}: rule_thresholds.CORE:S:0001.{problem}"
    assert str(raised.value) == expected
    global_path.write_text(_THRESHOLD.format(written), encoding="utf-8")
    with pytest.raises(ConfigUnreadableError) as raised:
        config_mod.get_global_config()
    assert str(raised.value) == f"{global_path}: rule_thresholds.CORE:S:0001.{problem}"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_a_threshold_entry_that_is_not_a_mapping_is_unreadable(tmp_path: Path, global_path: Path) -> None:
    body = "rule_thresholds:\n  CORE:S:0001: 5\n"
    root = _project(tmp_path, "config.yml", body)
    with pytest.raises(ConfigUnreadableError) as raised:
        config_mod.get_project_config(root)
    assert str(raised.value) == f"{root / '.ails' / 'config.yml'}: rule_thresholds.CORE:S:0001 must be a mapping"
    global_path.write_text(body, encoding="utf-8")
    with pytest.raises(ConfigUnreadableError) as raised:
        config_mod.get_global_config()
    assert str(raised.value) == f"{global_path}: rule_thresholds.CORE:S:0001 must be a mapping"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_a_whole_number_threshold_loads(tmp_path: Path, global_path: Path) -> None:
    root = _project(tmp_path, "config.yml", _THRESHOLD.format("5"))
    assert config_mod.get_project_config(root).rule_thresholds == {"CORE:S:0001": {"min_lines": 5}}


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_check_stops_on_a_threshold_that_is_not_a_number(tmp_path: Path, global_path: Path) -> None:
    root = _project(tmp_path, "config.yml", _THRESHOLD.format(".nan"))
    result = runner.invoke(app, ["check", str(root)])
    assert result.exit_code == 2
    assert (
        f"Error: {root / '.ails' / 'config.yml'}: rule_thresholds.CORE:S:0001.min_lines: "
        "reads as a special number (.nan or .inf), not a whole number" in result.output
    )
    assert "Traceback" not in result.output
