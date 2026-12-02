"""A fault a user can cause is logged with its path and cause, not swallowed silently."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.config.run_readers import RulesFolder


@pytest.fixture
def broken_rules_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A bundled-rules folder holding one agent config that is not valid YAML."""
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "config.yml").write_text("file_types: [unclosed\n  - : :\n", encoding="utf-8")
    monkeypatch.setattr(RulesFolder, "bundled_path", lambda _self: tmp_path)
    return tmp_path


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
