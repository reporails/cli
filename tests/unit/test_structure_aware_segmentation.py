"""Format-aware segmentation routing in the atomizer (structure-aware mode).

Prose splits into whole sentences; list/numbered items stay whole; the mode is
opt-in; the default keeps each paragraph line and list item whole.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext


def _texts(atoms, fmt: str) -> list[str]:
    return [a.text for a in atoms if a.format == fmt and a.kind != "heading"]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_unclosed_yaml_block_at_eof_stripped() -> None:
    # A body ---block opened by a YAML key with no closing --- (a Cursor
    # progressive_disclosure fragment running to EOF) is config, not instruction.
    md = (
        "# Skill\n\n"
        "---\n"
        "progressive_disclosure:\n"
        "  entry_point:\n"
        '    summary: "E2E testing"\n'
        "    when_to_use:\n"
        '      - "When testing web apps"\n'
    )
    texts = [a.text for a in tokenize(md, RunContext().home().cache_dir, "structure-aware")]
    assert not any("progressive_disclosure" in t or "entry_point" in t or "when_to_use" in t for t in texts)
