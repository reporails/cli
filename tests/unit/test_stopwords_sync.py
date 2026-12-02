"""`ails stopwords` vocab sync and extract: round trip, refused terms, unreadable files, target slots."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from reporails_cli.core.classify.stopwords import extract_all
from reporails_cli.core.classify.stopwords_sync import sync_vocab
from reporails_cli.interfaces.cli.stopwords_command import stopwords_app

pytestmark = [pytest.mark.unit, pytest.mark.subsys_lint]

_ALT = r"\b(?:x|y)\b"


def _rule(rule_dir: Path, checks: list[dict], vocab: object) -> Path:
    rule_dir.mkdir(parents=True, exist_ok=True)
    (rule_dir / "checks.yml").write_text(yaml.dump({"checks": checks}), encoding="utf-8")
    (rule_dir / "vocab.yml").write_text(yaml.dump(vocab), encoding="utf-8")
    return rule_dir


def _simple(pattern: str = _ALT) -> list[dict]:
    return [{"id": "R.c", "type": "deterministic", "pattern-regex": pattern}]


def _pattern(rule_dir: Path) -> str:
    return yaml.safe_load((rule_dir / "checks.yml").read_text(encoding="utf-8"))["checks"][0]["pattern-regex"]


def test_terms_that_do_not_read_back_as_the_list_are_refused(tmp_path: Path) -> None:
    rule = _rule(tmp_path / "r", _simple(), {"c": ["a)|(b", "c"]})
    result = sync_vocab(rule)
    assert result.updated == 0
    assert any("a)|(b" in m and "No pattern written" in m for m in result.messages)
    assert _pattern(rule) == _ALT


def test_term_that_breaks_the_regex_is_refused(tmp_path: Path) -> None:
    rule = _rule(tmp_path / "r", _simple(), {"c": ["a", "b("]})
    result = sync_vocab(rule)
    assert result.updated == 0
    assert any("does not compile" in m and "a|b(" in m for m in result.messages)
    assert _pattern(rule) == _ALT


def test_extract_reports_a_broken_checks_file(tmp_path: Path) -> None:
    rule = tmp_path / "r"
    rule.mkdir()
    (rule / "checks.yml").write_text("checks: [unclosed\n", encoding="utf-8")

    [result] = extract_all(tmp_path)
    assert result.vocab is None
    assert result.problem.startswith("is not valid YAML (")

    cli = CliRunner(env={"COLUMNS": "300"}).invoke(stopwords_app, ["extract", "--rules-root", str(tmp_path)])
    assert cli.exit_code == 0
    assert "is not valid YAML" in cli.output
    assert not (rule / "vocab.yml").exists()


def test_extract_names_the_file_once(tmp_path: Path) -> None:
    rule = tmp_path / "r"
    rule.mkdir()
    (rule / "checks.yml").write_text("checks: [unclosed\n", encoding="utf-8")
    [result] = extract_all(tmp_path)
    assert str(rule) not in result.problem
    cli = CliRunner(env={"COLUMNS": "400"}).invoke(stopwords_app, ["extract", "--rules-root", str(tmp_path)])
    assert cli.output.count(str(rule / "checks.yml")) == 1


def test_extract_skip_line_prints_a_bracketed_folder_intact(tmp_path: Path) -> None:
    rule = tmp_path / "[draft]"
    rule.mkdir()
    (rule / "checks.yml").write_text("checks: [unclosed\n", encoding="utf-8")
    cli = CliRunner(env={"COLUMNS": "400"}).invoke(stopwords_app, ["extract", "--rules-root", str(tmp_path)])
    assert str(rule / "checks.yml") in cli.output
