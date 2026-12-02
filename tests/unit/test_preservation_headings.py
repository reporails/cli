"""The preservation check on headings, through the real mapper: a heading that is itself an
instruction must survive a rewrite, and a bare negative heading is read the way the mapper reads
it, in any markdown style."""

from __future__ import annotations

import pytest

from tests.unit.test_preservation import _compare_edit

_NEVER = "# Service\n\n## Never Push Directly to Main\n\nOpen a pull request from a feature branch.\n"
_ALWAYS = "# Service\n\n## Always Run Tests Before Pushing\n\nOpen a pull request from a feature branch.\n"
_STEP = "# Skill\n\n### Step 2: Evaluate each check entry\n\nRead the entry and note what it needs.\n"
_TOPIC = "# Service\n\n## Deployment\n\nOpen a pull request from a feature branch.\n"
_DOUBLES = ("- Use mock objects in tests.\n", "- Use test doubles in the test suite.\n")
_NEGATED = ("- Do not use mock objects in tests.\n", "- Do not use test doubles in the test suite.\n")


def _doc(heading: str, items: tuple[str, ...]) -> str:
    return f"{heading}\n\n{''.join(items)}"


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_an_unchanged_procedure_step_title_is_ok(tmp_path) -> None:
    result = _compare_edit(tmp_path, _STEP, _STEP)
    assert result["ok"] is True
    assert result["lost_instructions"] == [] and result["added_instructions"] == []
