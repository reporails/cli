"""A fault a user can cause is logged with its path and cause, not swallowed silently."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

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
