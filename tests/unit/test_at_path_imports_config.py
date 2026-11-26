"""An agent's `at_path_imports:` entry is read only when it holds the text "yes" or "no"; anything else is refused."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.config import agent_config_at
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError

pytestmark = [pytest.mark.unit, pytest.mark.subsys_lint]

_SOURCE = 'source: "https://example.com/docs"'


def _config(tmp_path: Path, entry: str) -> Path:
    path = tmp_path / "claude" / "config.yml"
    path.parent.mkdir(parents=True)
    path.write_text(f"prefix: CLAUDE\nname: Claude Code\n{entry}\n", encoding="utf-8")
    return path


@pytest.mark.parametrize("value", ["yes", "no"])
def test_a_quoted_yes_or_no_is_read_as_written(tmp_path: Path, value: str) -> None:
    path = _config(tmp_path, f'at_path_imports: {{value: "{value}", {_SOURCE}}}')

    entry = agent_config_at(path).at_path_imports

    assert (entry.value, entry.source) == (value, "https://example.com/docs")


def test_an_absent_entry_reads_as_no(tmp_path: Path) -> None:
    assert agent_config_at(_config(tmp_path, "")).at_path_imports.value == "no"


@pytest.mark.parametrize(
    ("entry", "reading"),
    [
        pytest.param(f"at_path_imports: {{value: yes, {_SOURCE}}}", "reads as true/false", id="unquoted-yes"),
        pytest.param(f"at_path_imports: {{value: no, {_SOURCE}}}", "reads as true/false", id="unquoted-no"),
        pytest.param(f'at_path_imports: {{value: "maybe", {_SOURCE}}}', "reads as the text 'maybe'", id="other-text"),
        pytest.param(f"at_path_imports: {{{_SOURCE}}}", "is empty", id="no-value"),
    ],
)
def test_any_other_value_is_refused_naming_the_file_the_field_and_the_allowed_values(
    tmp_path: Path, entry: str, reading: str
) -> None:
    path = _config(tmp_path, entry)

    with pytest.raises(ConfigUnreadableError) as refused:
        agent_config_at(path)

    message = str(refused.value)
    assert message.startswith(f"{path}: at_path_imports.value ")
    assert reading in message
    assert '"yes" or "no"' in message


def test_an_entry_that_is_not_a_mapping_is_refused(tmp_path: Path) -> None:
    path = _config(tmp_path, 'at_path_imports: "yes"')

    with pytest.raises(ConfigUnreadableError, match=r"at_path_imports must be a mapping"):
        agent_config_at(path)
