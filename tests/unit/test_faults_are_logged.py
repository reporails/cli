"""A fault a user can cause is logged with its path and cause, not swallowed silently."""

from __future__ import annotations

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


def _broken_rule(tmp_path: Path):
    from reporails_cli.core.platform.dto.models import ClassifiedFile

    rule = tmp_path / "r.md"
    rule.write_text("---\nname: ok\npaths: [unclosed\n  - : :\n---\nbody\n", encoding="utf-8")
    return [ClassifiedFile(path=rule, file_type="rule")]
