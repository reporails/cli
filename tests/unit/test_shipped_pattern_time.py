"""The shipped hidden-character and secret-exfiltration patterns finish inside the search timeout on large input."""

from __future__ import annotations

from pathlib import Path

import regex as re
import yaml

from reporails_cli.core.platform.contract.rule_pattern import compile_rule_pattern

_RULES = Path(__file__).resolve().parents[2] / "framework" / "rules" / "core"
_PROSE = "Plain prose line with `code`, a link (https://example.com/a) and a number 42.\n"


def _pattern(slug: str) -> re.Pattern[str]:
    doc = yaml.safe_load((_RULES / slug / "checks.yml").read_text(encoding="utf-8"))
    return compile_rule_pattern(next(c["pattern-regex"] for c in doc["checks"] if "pattern-regex" in c))
