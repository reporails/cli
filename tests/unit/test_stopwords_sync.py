"""`ails stopwords` vocab sync and extract: round trip, refused terms, unreadable files, target slots."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml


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
