"""Checking one existing path never detects agents by walking the folder the command runs from.

The agent whose vocabulary reads target tokens is found under the target's own project when the token
is an existing path; only a capability word (`hooks`, `skills`) is read against the current folder's project.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reporails_cli.interfaces.cli.check_flow import CheckInputs


def _inputs(project_root: Path, targets: list[str], agent: str = "") -> CheckInputs:
    return CheckInputs(
        targets=targets,
        format_opt="json",
        agent=agent,
        exclude_dirs=None,
        exclude_files=None,
        ascii_mode=True,
        strict=False,
        verbose=False,
        heal=False,
        dry_run=False,
        cwd=False,
        project_root=project_root,
    )


@pytest.fixture
def scanned(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Record every directory agent detection is asked to scan."""
    seen: list[Path] = []

    def fake_detect(_run: Any, target: Path, *args: Any, **kwargs: Any) -> list[Any]:
        seen.append(Path(target))
        return [SimpleNamespace(agent_type=SimpleNamespace(id="claude"))]

    monkeypatch.setattr("reporails_cli.core.classify.capability_paths.detect_agents", fake_detect)
    return seen


def _two_projects(tmp_path: Path) -> tuple[Path, Path, Path]:
    cwd_project = tmp_path / "here"
    (cwd_project / ".git").mkdir(parents=True)
    (cwd_project / "CLAUDE.md").write_text("# Here\n", encoding="utf-8")
    for i in range(3):
        (cwd_project / "unrelated" / f"tree{i}").mkdir(parents=True)
        (cwd_project / "unrelated" / f"tree{i}" / "CLAUDE.md").write_text("# Other\n", encoding="utf-8")
    other = tmp_path / "elsewhere" / "proj"
    (other / ".git").mkdir(parents=True)
    target = other / "CLAUDE.md"
    target.write_text("# Proj\n", encoding="utf-8")
    return cwd_project, other, target
