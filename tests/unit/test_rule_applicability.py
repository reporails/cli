"""Bundled rules apply only to the kinds of file they fit."""

from __future__ import annotations

from pathlib import Path

import yaml

import reporails_cli

RULES = Path(reporails_cli.__file__).parents[2] / "framework" / "rules"


def _frontmatter(rule: str) -> dict:
    text = (RULES / "core" / rule / "rule.md").read_text(encoding="utf-8")
    return yaml.safe_load(text.split("---")[1])
