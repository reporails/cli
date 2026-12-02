"""The agent registry the mapper reads skips configs it cannot use."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.mapper import inspect as inspect_module
from reporails_cli.core.platform.config.run_context import RunContext


def _rules_dir(tmp_path: Path) -> Path:
    for name, text in (
        ("alpha", "agent: alpha\nfile_types: {}\n"),
        ("empty", ""),
        ("listy", "- not\n- a mapping\n"),
    ):
        (tmp_path / name).mkdir()
        (tmp_path / name / "config.yml").write_text(text, encoding="utf-8")
    return tmp_path


@pytest.mark.unit
@pytest.mark.subsys_map
def test_registry_skips_empty_and_non_mapping_configs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rules = _rules_dir(tmp_path)
    monkeypatch.setattr(RunContext, "rules_root", lambda _self: rules)
    assert inspect_module.load_registry(RunContext()) == {"alpha": {"agent": "alpha", "file_types": {}}}


@pytest.mark.unit
@pytest.mark.subsys_map
def test_registry_is_empty_without_a_rules_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(RunContext, "rules_root", lambda _self: tmp_path / "missing")
    assert inspect_module.load_registry(RunContext()) == {}
