"""CORE:S:0015 anchors on a skill slot folder; that finding is a Skills finding end to end."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from reporails_cli.core.mapper.inspect import load_registry
from reporails_cli.core.mapper.skills import record_skills
from reporails_cli.core.pipeline.assemble import _local_finding_type_resolver
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap

runner = CliRunner()

_SKILL = "---\nname: good\ndescription: Does a good thing when asked.\n---\n\n# Good\n\nUse it.\n"


def _fixture(root: Path) -> None:
    (root / ".claude/skills/good").mkdir(parents=True)
    (root / ".claude/skills/broken").mkdir()
    (root / ".claude/skills/good/SKILL.md").write_text(_SKILL, encoding="utf-8")
    (root / ".claude/skills/broken/notes.md").write_text("# Notes\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text("# Project\n\nRun tests with pytest.\n", encoding="utf-8")


@pytest.mark.integration
@pytest.mark.subsys_map
def test_slot_finding_wire_type_is_skills_and_its_file_is_generic(tmp_path: Path) -> None:
    _fixture(tmp_path)
    recs = tuple(
        FileRecord(path=(tmp_path / rel).as_posix(), content_hash=rel, type=t, agent="claude")
        for rel, t in (
            (".claude/skills/good/SKILL.md", "skills"),
            (".claude/skills/broken/notes.md", "skills"),
            ("CLAUDE.md", "main"),
        )
    )
    rmap = RulesetMap(schema_version="1", embedding_model="", generated_at="2026-01-01T00:00:00Z", files=recs, atoms=())
    record_skills(rmap.files, ["claude"], tmp_path, RunContext())
    typed = _local_finding_type_resolver(
        RunContext(), SimpleNamespace(ruleset_map=rmap, scan_root=tmp_path), load_registry(RunContext())
    )  # type: ignore[arg-type]
    assert typed((tmp_path / ".claude/skills/broken").as_posix()) == "skills"
    assert typed((tmp_path / ".claude/skills/broken/notes.md").as_posix()) == "generic"
    assert typed(str(tmp_path / ".claude/skills/broken/README.md")) == "generic"  # unmapped, in a slot: a plain file
    assert typed(str(tmp_path / ".claude/skills/good/extra/README.md")) == "skills"  # below a recorded skill
    assert typed(str(tmp_path / "CLAUDE.md")) == "main"
