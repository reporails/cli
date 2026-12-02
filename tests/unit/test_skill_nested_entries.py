"""Skill membership holds for skills nested below the project root and for user-level skills."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from reporails_cli.core.mapper import skills as skills_module
from reporails_cli.core.mapper.skills import record_skills
from reporails_cli.core.platform.config.run_context import RunContext
from tests.unit.run_args import with_run_exclusions


def _registry(*entry_patterns: str) -> dict[str, dict[str, Any]]:
    return {"claude": {"file_types": {"skills": {"entry_patterns": list(entry_patterns)}}}}


def _rec(path: Path, type_: str = "skills") -> SimpleNamespace:
    return SimpleNamespace(
        path=path.as_posix(),
        type=type_,
        skill="",
        loading="on_invocation",
        scope="task_scoped",
        globs=(),
        agent="claude",
    )


def _record(root: Path, rels: list[str], registry: dict[str, dict[str, Any]]) -> dict[str, SimpleNamespace]:
    recs = {rel: _rec(root / rel) for rel in rels}
    with patch.object(skills_module, "load_registry", return_value=registry):
        record_skills(tuple(recs.values()), ["claude"], root, RunContext())
    return recs


def _resolver(root: Path, skill: Path) -> Any:
    from reporails_cli.core.mapper.inspect import load_registry
    from reporails_cli.core.pipeline.assemble import _local_finding_type_resolver

    rec = _rec(skill / "SKILL.md")
    rec.skill = skill.as_posix()
    inp = SimpleNamespace(ruleset_map=SimpleNamespace(files=[rec]), scan_root=root)
    return _local_finding_type_resolver(RunContext(), inp, load_registry(RunContext()))  # type: ignore[arg-type]


def _write(root: Path, rel: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("---\nname: x\ndescription: y\n---\nbody\n", encoding="utf-8")


def _entry_check(root: Path, agent: str) -> Any:
    from reporails_cli.core.classify import classify_files, load_file_types
    from reporails_cli.core.lint.mechanical.checks_advanced import skill_entrypoint_present

    files = sorted(p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts)
    recs = [_rec(p, "skills" if "skills" in p.parts else "generic") for p in files]
    record_skills(tuple(recs), [agent], root, RunContext())
    skills = {r.path: r.skill for r in recs if r.skill}
    classified = classify_files(
        root,
        files,
        load_file_types(
            RunContext().rules().file_type_documents(agent), agent, config=RunContext().project_config(root)
        ),
        RunContext(),
        skills=skills,
    )
    return skill_entrypoint_present(RunContext(), root, with_run_exclusions(root, {"entry": "SKILL.md"}), classified)


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_skills_root_is_not_guessed_from_a_stray_skill_md(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor/skills/SKILL.md")
    _write(tmp_path, ".cursor/skills/a/SKILL.md")
    _write(tmp_path, ".cursor/rules/base.mdc")
    assert _entry_check(tmp_path, "cursor").passed


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_folder_without_entry_is_flagged_under_a_one_level_root(tmp_path: Path) -> None:
    _write(tmp_path, ".claude/skills/a/SKILL.md")
    _write(tmp_path, ".claude/skills/b/notes.md")
    result = _entry_check(tmp_path, "claude")
    assert not result.passed
    assert ".claude/skills/b" in result.message


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_category_folder_under_an_any_depth_root_is_not_flagged(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor/skills/cat/a/SKILL.md")
    _write(tmp_path, ".cursor/skills/top/SKILL.md")
    assert _entry_check(tmp_path, "cursor").passed
