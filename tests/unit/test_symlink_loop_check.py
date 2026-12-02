"""A circular symlink named like an instruction file is skipped by every stage of a check."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.agents import get_all_instruction_files, get_all_scannable_files
from reporails_cli.core.platform.config.run_context import RunContext


def _project_with_loop(root: Path) -> Path:
    (root / "CLAUDE.md").write_text("# Project\n\nRun the tests before every commit.\n", encoding="utf-8")
    loop = root / "loop"
    loop.mkdir()
    (loop / "CLAUDE.md").symlink_to("x")
    (loop / "x").symlink_to("CLAUDE.md")
    return loop / "CLAUDE.md"


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_discovery_leaves_out_a_looping_link_and_keeps_the_real_file(tmp_path: Path) -> None:
    looping = _project_with_loop(tmp_path)
    for files in (get_all_instruction_files(RunContext(), tmp_path), get_all_scannable_files(RunContext(), tmp_path)):
        assert looping not in files
        assert any(f.name == "CLAUDE.md" and f.parent == tmp_path for f in files)


def _resolve_raising(monkeypatch: pytest.MonkeyPatch, winerror: int) -> None:
    def fake_resolve(self: Path, strict: bool = False) -> Path:
        exc = OSError(22, "windows resolve failure")
        exc.winerror = winerror  # type: ignore[attr-defined]
        raise exc

    monkeypatch.setattr(Path, "resolve", fake_resolve)
