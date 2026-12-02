"""What a line holds, read as the author wrote it.

A bold label before a dash titles the instruction after it (`**Update narrative** — update the date`); a
`never` followed by what it excludes closes a contrast (`…, never the two-file base`) rather than starting a
prohibition; and a task list's checkbox is not a word of its item.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper.instructions import instruction_texts


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(
    "sentence",
    [
        "**Update narrative** — update `last_verified` date in the frontmatter",
        "**Run validator** — `uv run python scripts/validate_registry.py`",
        "*Do not treat the base load as targeted — the targeted rule governs the loads, never the two-file base.*",
        "Keep the rule local, never a global one.",
    ],
)
def test_a_label_or_a_contrast_is_part_of_its_instruction(sentence: str) -> None:
    assert instruction_texts(sentence) == [sentence]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_a_prohibition_after_a_comma_still_starts_its_own_instruction() -> None:
    assert len(instruction_texts("Keep the rule local, never commit a global one.")) == 2
