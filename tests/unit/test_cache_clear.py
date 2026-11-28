"""`ails cache clear` on cache shapes a link or a stray file can produce."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

import pytest
from typer.testing import CliRunner

from reporails_cli.core.cache import removal
from reporails_cli.interfaces.cli.main import app

pytestmark = [pytest.mark.unit, pytest.mark.subsys_caching]

runner = CliRunner(env={"COLUMNS": "200"})


@pytest.fixture(name="cache")
def _cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cache = tmp_path / "home" / "cache"
    cache.mkdir(parents=True)
    monkeypatch.setattr("reporails_cli.core.platform.config.run_context.get_global_cache_dir", lambda: cache)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon.is_daemon_running", lambda run: False)
    return cache


def _outside(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep" * 1000, encoding="utf-8")
    return outside


@pytest.mark.parametrize("name", ["map-atoms", "full-map"])
def test_a_map_folder_linked_elsewhere_is_unlinked_and_its_target_kept(cache: Path, tmp_path: Path, name: str) -> None:
    outside = _outside(tmp_path)
    (cache / name).symlink_to(outside, target_is_directory=True)
    result = runner.invoke(app, ["cache", "clear"])
    assert result.exit_code == 0, result.output
    assert not (cache / name).is_symlink()
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "keep" * 1000
    assert "0 B freed" in result.output


def test_a_link_inside_the_maps_to_an_outside_file_is_not_counted_and_the_file_stays(
    cache: Path, tmp_path: Path
) -> None:
    outside = _outside(tmp_path)
    shard = cache / "map-atoms" / "abc"
    shard.mkdir(parents=True)
    (shard / "f.json").symlink_to(outside / "keep.txt")
    (shard / "inner").symlink_to(outside, target_is_directory=True)
    result = runner.invoke(app, ["cache", "clear"])
    assert result.exit_code == 0, result.output
    assert (outside / "keep.txt").exists()
    assert not (cache / "map-atoms").exists()
    assert "0 B freed" in result.output


def test_paths_stay_whole_at_a_narrow_width(cache: Path) -> None:
    (cache / "map-atoms").mkdir()
    (cache / "map-atoms" / "a.json").write_text("{}", encoding="utf-8")
    result = CliRunner(env={"COLUMNS": "30"}).invoke(app, ["cache", "clear"])
    assert f"Removed {cache / 'map-atoms'}\n" in result.output


def _stored(cache: Path) -> Path:
    shard = cache / "map-atoms" / "abc"
    shard.mkdir(parents=True)
    for name in ("a.json", "b.json"):
        (shard / name).write_text("{}" * 50, encoding="utf-8")
    (cache / "full-map").mkdir()
    (cache / "full-map" / "k.json").write_text("{}", encoding="utf-8")
    return shard


class _Transport:
    """A daemon socket that accepts the shutdown request."""

    def exchange(self, *args: object, **kwargs: object) -> dict[str, object]:
        return {}


def test_a_daemon_that_does_not_exit_leaves_every_map_in_place(cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from reporails_cli.core.mapper import daemon

    shard = _stored(cache)
    monkeypatch.setattr(daemon, "is_daemon_running", lambda run: True)
    monkeypatch.setattr(daemon, "_RETIRE_TIMEOUT_S", 0.2)
    monkeypatch.setattr("reporails_cli.core.platform.adapters.daemon_socket.UnixDaemonSocket", _Transport)
    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) as busy:
        monkeypatch.setattr(daemon, "daemon_pid", lambda run: busy.pid)
        try:
            result = runner.invoke(app, ["cache", "clear"])
        finally:
            busy.kill()
    assert result.exit_code == 1, result.output
    assert "still running" in result.output
    assert len(result.output.strip().splitlines()) == 1
    assert (shard / "a.json").exists() and (cache / "full-map" / "k.json").exists()
    assert "Traceback" not in result.output


def test_a_file_that_cannot_be_removed_is_named_and_the_rest_is_cleared(
    cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shard = _stored(cache)
    real_unlink = Path.unlink

    def deny(self: Path, missing_ok: bool = False) -> None:
        if self.name == "a.json":
            raise PermissionError(13, "Permission denied")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", deny)
    result = runner.invoke(app, ["cache", "clear"])
    assert result.exit_code == 1, result.output
    assert f"Could not remove {shard / 'a.json'}: Permission denied" in " ".join(result.output.split())
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit)
    assert not (shard / "b.json").exists()
    assert not (cache / "full-map").exists()


def test_a_folder_that_vanishes_during_the_clear_is_not_an_error(cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shard = _stored(cache)
    real_rmdir = Path.rmdir

    def vanish(self: Path) -> None:
        real_rmdir(self)
        if self.name == "abc":
            raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(Path, "rmdir", vanish)
    result = runner.invoke(app, ["cache", "clear"])
    assert result.exit_code == 0, result.output
    assert not shard.exists() and not (cache / "full-map").exists()


@pytest.mark.parametrize(
    "root", [PurePosixPath("/cache/full-map"), PureWindowsPath("C:\\cache\\full-map")], ids=["posix", "windows"]
)
def test_a_locked_file_is_named_once_not_again_for_each_folder_above_it(
    root: PurePath, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = PermissionError(13, "Permission denied")
    monkeypatch.setattr(removal, "_remove_folder_entry", lambda _folder: error)
    shard = root / "ab"
    left = [removal._left_message(shard / "map.bin", error)]  # type: ignore[arg-type]
    removal._note_folder(shard, left)  # type: ignore[arg-type]
    removal._note_folder(root, left)  # type: ignore[arg-type]
    assert len(left) == 1
