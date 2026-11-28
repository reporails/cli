"""A fault a user can cause is logged with its path and cause, not swallowed silently."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from reporails_cli.core.discovery import file_tags, project_root
from reporails_cli.core.mapper import inspect as mapper_inspect
from reporails_cli.core.platform.config import config as platform_config
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.config.run_readers import RulesFolder
from reporails_cli.core.platform.contract.errors import BundledConfigMissingError


@pytest.fixture
def broken_rules_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A bundled-rules folder holding one agent config that is not valid YAML."""
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "config.yml").write_text("file_types: [unclosed\n  - : :\n", encoding="utf-8")
    monkeypatch.setattr(RulesFolder, "bundled_path", lambda _self: tmp_path)
    return tmp_path


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_root_markers_warns_about_an_unreadable_agent_config(broken_rules_dir: Path, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger=platform_config.logger.name):
        assert project_root.root_markers(RunContext().rules().bundled_file_type_documents()) == ()
    assert str(broken_rules_dir / "broken" / "config.yml") in caplog.text


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_memory_surface_dirs_warns_about_an_unreadable_agent_config(broken_rules_dir: Path, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger=platform_config.logger.name), pytest.raises(BundledConfigMissingError):
        file_tags._memory_surface_dirs(RunContext().rules().bundled_file_type_documents())
    assert str(broken_rules_dir / "broken" / "config.yml") in caplog.text


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_config_surface_patterns_warns_about_an_unreadable_agent_config(broken_rules_dir: Path, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger=platform_config.logger.name), pytest.raises(BundledConfigMissingError):
        file_tags._config_surface_patterns(RunContext().rules().bundled_file_type_documents())
    assert str(broken_rules_dir / "broken" / "config.yml") in caplog.text


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_unreadable_tokenizer_file_is_warned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    from reporails_cli.core.mapper import atom_build

    models = tmp_path / "minilm-l6-v2"
    models.mkdir()
    (models / "tokenizer.json").write_text("not json", encoding="utf-8")
    monkeypatch.setattr("reporails_cli.core.mapper.atom_build.get_models_path", lambda _run: tmp_path)
    atom_build._subword_tokenizer.cache_clear()
    try:
        with caplog.at_level(logging.WARNING, logger=atom_build.logger.name):
            assert atom_build._subword_tokenizer(str(models / "tokenizer.json")) is None
    finally:
        atom_build._subword_tokenizer.cache_clear()
    assert "tokenizer.json" in caplog.text


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_a_fault_while_reading_credentials_is_not_hidden_by_error_rendering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reporails_cli.core.platform.dto.diagnostics import FunnelError
    from reporails_cli.interfaces.mcp import tools

    def boom() -> bool:
        raise RuntimeError("credential store exploded")

    run = RunContext()
    monkeypatch.setattr(run, "has_api_key", boom)
    with pytest.raises(RuntimeError, match="credential store exploded"):
        tools._attach_funnel({}, FunnelError(error="rate_limit_exceeded"), run)


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_a_globs_value_starting_with_a_star_is_read(tmp_path: Path) -> None:
    rule = tmp_path / "r.mdc"
    rule.write_text("---\ndescription: Style\nglobs: *.tsx\n---\nbody\n", encoding="utf-8")
    assert mapper_inspect._parse_frontmatter_globs(rule, "globs") == ("*.tsx",)


def _broken_rule(tmp_path: Path):
    from reporails_cli.core.platform.dto.models import ClassifiedFile

    rule = tmp_path / "r.md"
    rule.write_text("---\nname: ok\npaths: [unclosed\n  - : :\n---\nbody\n", encoding="utf-8")
    return [ClassifiedFile(path=rule, file_type="rule")]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_key_and_extra_key_checks_leave_a_block_that_is_not_yaml_to_the_yaml_check(tmp_path: Path) -> None:
    from reporails_cli.core.lint.mechanical.checks import frontmatter_key
    from reporails_cli.core.lint.mechanical.checks_advanced import frontmatter_extra_keys, frontmatter_valid_yaml

    files = _broken_rule(tmp_path)
    assert frontmatter_key(RunContext(), tmp_path, {"key": "paths"}, files).passed
    assert frontmatter_extra_keys(RunContext(), tmp_path, {"allowed": ["paths"]}, files).passed
    result = frontmatter_valid_yaml(RunContext(), tmp_path, {}, files)
    assert result.passed is False
    assert result.occurrences is not None and result.occurrences[0][0] == "r.md:4"


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_a_project_config_that_is_not_yaml_is_refused_in_one_line(tmp_path: Path) -> None:
    from reporails_cli.core.platform.config.config import get_project_config
    from reporails_cli.core.platform.contract.errors import ConfigUnreadableError

    (tmp_path / ".ails").mkdir()
    config = tmp_path / ".ails" / "config.yml"
    config.write_text("exclude_dirs: [unclosed\n  x: : y\n", encoding="utf-8")
    with pytest.raises(ConfigUnreadableError) as caught:
        get_project_config(tmp_path)
    assert str(config) in str(caught.value)
    assert "\n" not in str(caught.value)


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_load_yaml_file_rereads_an_edited_file(tmp_path: Path) -> None:
    from reporails_cli.core.platform.utils.utils import load_yaml_file

    f = tmp_path / "c.yml"
    f.write_text("a: 1\n", encoding="utf-8")
    assert load_yaml_file(f) == {"a": 1}
    f.write_text("a: 22\n", encoding="utf-8")
    assert load_yaml_file(f) == {"a": 22}
