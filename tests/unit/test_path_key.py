"""The key a finding path is reported under: project-relative, then `~/` under any home spelling, then as given."""

from __future__ import annotations

from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.utils import utils
from reporails_cli.core.platform.utils.utils import (
    given_path_key,
    outside_home_key,
    path_key,
    resolved_home,
    under_anchors,
)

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


def test_the_anchors_hold_the_root_and_the_home_spelled_resolved_first(home_and_alias: tuple[Path, Path]) -> None:
    home, written = home_and_alias
    anchors = _anchors(Path("/proj"))
    assert anchors.root == Path("/proj")
    assert anchors.homes == (home, written)


def test_a_path_in_the_project_is_named_relative_to_it(tmp_path: Path) -> None:
    anchors = _anchors(tmp_path)
    assert path_key(str(tmp_path / ".claude" / "rules" / "a.md"), anchors) == ".claude/rules/a.md"
    assert path_key(str(tmp_path), anchors) == "."


def test_a_relative_path_is_named_as_a_project_path(tmp_path: Path) -> None:
    anchors = _anchors(tmp_path)
    assert path_key("CLAUDE.md", anchors) == "CLAUDE.md"
    assert path_key("./sub//a.md", anchors) == "sub/a.md"


@pytest.mark.parametrize("spelling", ["resolved", "written"])
def test_a_path_in_the_home_folder_is_named_with_a_tilde_whichever_way_it_is_spelled(
    tmp_path: Path, home_and_alias: tuple[Path, Path], spelling: str
) -> None:
    home = dict(zip(("resolved", "written"), home_and_alias, strict=True))[spelling]
    anchors = _anchors(tmp_path / "project")
    assert path_key(str(home / ".claude" / "CLAUDE.md"), anchors) == "~/.claude/CLAUDE.md"
    assert outside_home_key(home / ".claude" / "CLAUDE.md", anchors) == "~/.claude/CLAUDE.md"
    assert under_anchors(home / ".claude" / "CLAUDE.md", anchors)


def test_the_project_wins_over_the_home_folder_it_sits_in(home_and_alias: tuple[Path, Path]) -> None:
    home, _written = home_and_alias
    anchors = _anchors(home / "project")
    assert path_key(str(home / "project" / "CLAUDE.md"), anchors) == "CLAUDE.md"
    assert outside_home_key(home / "project" / "CLAUDE.md", anchors) is None
    assert under_anchors(home / "project" / "CLAUDE.md", anchors)


def test_a_path_outside_the_project_and_the_home_folder_is_named_as_given(
    tmp_path: Path, home_and_alias: tuple[Path, Path]
) -> None:
    home, _written = home_and_alias
    anchors = _anchors(tmp_path / "project")
    elsewhere = home.parent / "elsewhere.md"
    assert path_key(str(elsewhere), anchors) == elsewhere.as_posix()
    assert path_key("~/x", anchors) == "~/x"
    assert path_key("/elsewhere/x.md", anchors) == "/elsewhere/x.md"
    assert outside_home_key(home.parent / "elsewhere.md", anchors) is None
    assert not under_anchors(home.parent / "elsewhere.md", anchors)


@pytest.fixture
def windows_paths(monkeypatch: pytest.MonkeyPatch) -> PathAnchors:
    """Anchors on a Windows drive, with the key's path class set to Windows paths."""
    monkeypatch.setattr(utils, "Path", PureWindowsPath)
    return PathAnchors(PureWindowsPath("C:/Users/me/proj"), (PureWindowsPath("C:/Users/me"),))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("given", "key"),
    [
        ("C:\\Users\\me\\proj\\CLAUDE.md", "CLAUDE.md"),
        ("C:\\Users\\me\\.claude\\CLAUDE.md", "~/.claude/CLAUDE.md"),
        ("D:\\data\\notes.md", "D:/data/notes.md"),
        ("src\\x.md", "src/x.md"),
        ("\\foo\\bar.md", "/foo/bar.md"),
        ("/foo", "/foo"),
        ("/c/Users/me/proj/src", "/c/Users/me/proj/src"),
    ],
)
def test_a_windows_path_is_named_by_where_it_sits_and_a_drive_less_rooted_one_is_outside(
    windows_paths: PathAnchors, given: str, key: str
) -> None:
    assert path_key(given, windows_paths) == key


def test_a_posix_rooted_path_outside_both_anchors_is_named_as_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(utils, "Path", PurePosixPath)
    anchors = PathAnchors(PurePosixPath("/proj"), (PurePosixPath("/home/me"),))  # type: ignore[arg-type]
    assert path_key("/foo", anchors) == "/foo"
    assert path_key("/proj/a.md", anchors) == "a.md"
    assert path_key("/home/me/.claude/CLAUDE.md", anchors) == "~/.claude/CLAUDE.md"


@pytest.mark.parametrize("given", ["./src/", "docs/", "sub/../CLAUDE.md", "src\\x.md"])
def test_a_relative_path_keeps_the_way_it_was_written_in_a_label(windows_paths: PathAnchors, given: str) -> None:
    assert given_path_key(given, windows_paths) == given


def test_a_rooted_path_under_the_project_or_home_is_given_its_key_and_any_other_stays_as_written(
    windows_paths: PathAnchors,
) -> None:
    assert given_path_key("C:\\Users\\me\\proj\\src", windows_paths) == "src"
    assert given_path_key("C:\\Users\\me\\.claude\\CLAUDE.md", windows_paths) == "~/.claude/CLAUDE.md"
    assert given_path_key("D:\\data\\notes.md", windows_paths) == "D:\\data\\notes.md"
    assert given_path_key("\\foo\\bar.md", windows_paths) == "\\foo\\bar.md"


def test_the_resolved_home_is_the_first_spelling(home_and_alias: tuple[Path, Path]) -> None:
    home, written = home_and_alias
    assert resolved_home(_anchors(Path("/proj")).homes) == home != written


def test_the_key_of_a_path_makes_no_file_system_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    anchors = _anchors(tmp_path)

    def refuse(self: Path, strict: bool = False) -> Path:
        raise AssertionError("the path key resolved a path")

    monkeypatch.setattr(Path, "resolve", refuse)
    assert path_key(str(tmp_path / "a.md"), anchors) == "a.md"
    assert path_key("/elsewhere/a.md", anchors) == "/elsewhere/a.md"
    assert outside_home_key(tmp_path / "a.md", anchors) is None
