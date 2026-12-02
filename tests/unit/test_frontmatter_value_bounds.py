"""`frontmatter_key` bounds the parsed value of a key: its length and a forbidden pattern."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.lint.mechanical.checks import frontmatter_key
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import ClassifiedFile
from tests.unit.run_args import with_run_exclusions

_REL = ".claude/skills/example/SKILL.md"
_RESERVED = "(?i:anthropic|claude)"


def _skill(root: Path, text: str) -> list[ClassifiedFile]:
    path = root / _REL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return [ClassifiedFile(path=path, file_type="skill")]


def _name_check(root: Path, files: list[ClassifiedFile]) -> bool:
    args = {"key": "name", "max_length": 64, "value_pattern_absent": _RESERVED}
    return frontmatter_key(RunContext(), root, with_run_exclusions(root, args), files).passed


def _description_check(root: Path, files: list[ClassifiedFile]) -> bool:
    args = {"key": "description", "max_length": 1024}
    return frontmatter_key(RunContext(), root, with_run_exclusions(root, args), files).passed
