"""Skill membership decides which files the skill rules judge."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.lint.rule_runner import run_m_probes
from reporails_cli.core.platform.config.run_context import RunContext

LONG = "\n".join(f"line {i}" for i in range(601)) + "\n"
SHORT = "---\nname: a\ndescription: does a thing\n---\n" + "\n".join(f"l{i}" for i in range(16)) + "\n"


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _run(root: Path, files: list[Path], skills: dict[str, str] | None) -> list:
    return run_m_probes(
        RunContext(),
        root,
        files,
        agent="claude",
        skills=skills,
        exclusions=load_run_exclusions(RunContext().project_config(root), root),
    )


def _ids(findings: list, rel: str) -> set[str]:
    return {f.rule for f in findings if f.file.replace("\\", "/").endswith(rel)}
