"""A folder spelled two ways (a symlinked or Windows short `RUNNER~1` name beside its resolved name) reads as one.

A symlinked folder stands in for the short alias: the resolved and the written spelling differ, the folder is the same.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.utils.utils import (
    config_pattern_matches,
)
from reporails_cli.interfaces.cli.check_notices import _emit_unlisted_files


def _matches(rel: str, pattern: str, *, full_path: str | None = None, ignore_case: bool = False) -> bool:
    """`config_pattern_matches` over the home and `~` expansion a fresh run context reads."""
    run = RunContext()
    return config_pattern_matches(
        rel,
        pattern,
        full_path=full_path,
        home=run.home().user_home,
        expand_user=run.expand_user,
        ignore_case=ignore_case,
    )


pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify]


@pytest.fixture
def aliased(tmp_path: Path) -> tuple[Path, Path]:
    """`(real, alias)`: a folder and a symlink to it, so a path has a resolved and a written spelling."""
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    return real.resolve(), alias


@pytest.fixture
def aliased_home(aliased: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """A home folder the environment spells through the alias; returns `(resolved home, written home)`."""
    real, alias = aliased
    (real / "home" / ".claude" / "skills").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(alias / "home"))
    monkeypatch.setenv("USERPROFILE", str(alias / "home"))
    return real / "home", alias / "home"


def test_a_file_in_the_run_folder_is_named_relative_to_it_with_slashes(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    guide = tmp_path / "docs" / "guide.md"
    _emit_unlisted_files(RunContext(), [guide], tmp_path, tmp_path, "json", agent="claude")
    assert capsys.readouterr().err.startswith("docs/guide.md is not loaded by Claude Code; ")


def test_a_file_of_another_project_is_named_by_its_path(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    rule = tmp_path / "proj" / ".claude" / "rules" / "x.md"
    _emit_unlisted_files(RunContext(), [rule], tmp_path / "proj", tmp_path / "cwd", "json", agent="claude")
    assert capsys.readouterr().err.startswith(f"{rule} is not an instruction file in the project at ")
