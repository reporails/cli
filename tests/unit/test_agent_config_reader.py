"""One reader for an agent's config.yml: every reader of it handles a broken file the same way."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import pytest

from reporails_cli.core.discovery.agent_config import load_config_file_types
from reporails_cli.core.platform.config.claude_settings import _settings_patterns
from reporails_cli.core.platform.config.config import (
    agent_config_at,
    get_agent_config_path,
    iter_agent_configs,
    read_agent_config,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.config.run_readers import RulesFolder
from reporails_cli.core.platform.dto.results import AgentConfig
from reporails_cli.core.platform.utils.utils import fast_yaml_load

pytestmark = [pytest.mark.unit, pytest.mark.subsys_lint]

GOOD = (
    "prefix: CLA\nname: Claude\nfile_types:\n  config:\n    scopes:\n"
    "      user:\n        patterns: ['~/.claude/settings.json']\n"
)

BROKEN = [
    pytest.param(b"\xff\xfe\x00bad", "is not UTF-8 text", id="non-utf8"),
    pytest.param(b"a: [1, 2\n", "is not valid YAML (", id="invalid-yaml"),
    pytest.param(b"", "is empty", id="empty"),
    pytest.param(b"- a\n- b\n", "is not a mapping", id="list"),
]


def _write(rules_root: Path, content: bytes) -> Path:
    path = rules_root / "claude" / "config.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _skips(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]


def _readers(rules_root: Path, path: Path) -> list[tuple[Callable[[], object], object]]:
    """Each of the four readers of the config at `path`, with the value it returns for no config."""

    def _guarded(read: Callable[[], object]) -> Callable[[], object]:
        def _run() -> object:
            with (
                patch("reporails_cli.core.platform.config.claude_settings.get_agent_config_path", return_value=path),
                patch.object(RulesFolder, "config_path", return_value=rules_root / "none.yml"),
            ):
                return read()

        return _run

    return [
        (_guarded(lambda: agent_config_at(get_agent_config_path("claude", rules_root))), AgentConfig()),
        (_guarded(lambda: list(iter_agent_configs(rules_root))), []),
        (
            _guarded(lambda: load_config_file_types(RunContext().rules().file_type_documents("claude", [rules_root]))),
            None,
        ),
        (_guarded(lambda: _settings_patterns(rules_root)), {}),
    ]


@pytest.mark.parametrize(("content", "problem"), BROKEN)
def test_a_broken_agent_config_is_skipped_with_one_warning_per_reader(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, content: bytes, problem: str
) -> None:
    path = _write(tmp_path, content)
    for read, empty in _readers(tmp_path, path):
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            assert read() == empty
        warnings = _skips(caplog)
        assert len(warnings) == 1, warnings
        assert warnings[0].startswith(f"Skipping agent config {path}: {problem}")


@pytest.mark.parametrize(("content", "problem"), BROKEN)
def test_read_agent_config_returns_none_for_a_broken_file(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, content: bytes, problem: str
) -> None:
    path = _write(tmp_path, content)
    with caplog.at_level(logging.WARNING):
        assert read_agent_config(path) is None
    assert [m.startswith(f"Skipping agent config {path}: {problem}") for m in _skips(caplog)] == [True]


def test_an_absent_agent_config_logs_nothing(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "claude" / "config.yml"
    with caplog.at_level(logging.DEBUG):
        assert read_agent_config(path) is None
        assert [read() for read, _ in _readers(tmp_path, path)] == [empty for _, empty in _readers(tmp_path, path)]
    assert _skips(caplog) == []


def test_a_good_agent_config_reads_in_every_reader(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = _write(tmp_path, GOOD.encode())
    with caplog.at_level(logging.DEBUG):
        config, configs, file_types, settings = (read() for read, _ in _readers(tmp_path, path))
    assert isinstance(config, AgentConfig)
    assert (config.prefix, config.name) == ("CLA", "Claude")
    assert configs == [(path.parent, read_agent_config(path))]
    assert file_types == {"config": {"scopes": {"user": {"patterns": ["~/.claude/settings.json"]}}}}
    assert settings == {"user": ["~/.claude/settings.json"]}
    assert _skips(caplog) == []


def test_an_unchanged_agent_config_is_parsed_once(tmp_path: Path) -> None:
    path = _write(tmp_path, GOOD.encode())
    with patch("reporails_cli.core.platform.utils.utils.fast_yaml_load", wraps=fast_yaml_load) as parse:
        first = read_agent_config(path)
        second = read_agent_config(path)
    assert first is second
    assert parse.call_count == 1


def test_an_edited_agent_config_is_read_again(tmp_path: Path) -> None:
    path = _write(tmp_path, GOOD.encode())
    before = read_agent_config(path)
    assert before is not None
    assert before["prefix"] == "CLA"
    path.write_text(GOOD.replace("CLA", "CLAUDE"), encoding="utf-8")
    after = read_agent_config(path)
    assert after is not None
    assert after["prefix"] == "CLAUDE"


def test_a_broken_agent_config_warns_on_every_read(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = _write(tmp_path, b"- a\n- b\n")
    with caplog.at_level(logging.WARNING):
        assert read_agent_config(path) is None
        assert read_agent_config(path) is None
    assert len(_skips(caplog)) == 2


def test_display_names_fall_back_to_the_agent_id_when_the_config_has_no_name(tmp_path: Path) -> None:
    _write(tmp_path, GOOD.encode())
    folder = RulesFolder(lambda: tmp_path)
    assert folder.display_names(["claude", "missing"]) == {"claude": "Claude", "missing": "missing"}


def test_an_agent_read_holds_the_path_documents_and_excludes_of_one_agent(tmp_path: Path) -> None:
    path = _write(tmp_path, (GOOD + "excludes: ['vendor/**']\n").encode())
    read = RulesFolder(lambda: tmp_path / "other").agent_read("claude", tmp_path)
    assert (read.agent, read.config_path) == ("claude", path)
    assert [doc["prefix"] for doc in read.documents] == ["CLA"]
    assert read.excludes == ("vendor/**",)


def test_the_agent_config_mapping_cannot_be_modified(tmp_path: Path) -> None:
    data = read_agent_config(_write(tmp_path, GOOD.encode()))
    assert data is not None
    with pytest.raises(TypeError):
        data["prefix"] = "X"  # type: ignore[index]
