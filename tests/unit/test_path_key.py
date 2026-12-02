"""The key a finding path is reported under: project-relative, then `~/` under any home spelling, then as given."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.utils import utils

pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify]


@pytest.fixture
def home_and_alias(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """`(resolved home, written home)`: a home folder the environment spells through a symlink."""
    real = (tmp_path / "real").resolve()
    (real / "home").mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    monkeypatch.setenv("HOME", str(alias / "home"))
    monkeypatch.setenv("USERPROFILE", str(alias / "home"))
    return real / "home", alias / "home"


def _anchors(root: Path) -> PathAnchors:
    return RunContext().home().anchors(root)


@pytest.fixture
def windows_paths(monkeypatch: pytest.MonkeyPatch) -> PathAnchors:
    """Anchors on a Windows drive, with the key's path class set to Windows paths."""
    monkeypatch.setattr(utils, "Path", PureWindowsPath)
    return PathAnchors(PureWindowsPath("C:/Users/me/proj"), (PureWindowsPath("C:/Users/me"),))  # type: ignore[arg-type]
