"""`ails cache clear` on cache shapes a link or a stray file can produce."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

pytestmark = [pytest.mark.unit, pytest.mark.subsys_caching]

runner = CliRunner(env={"COLUMNS": "200"})


@pytest.fixture(name="cache")
def _cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cache = tmp_path / "home" / "cache"
    cache.mkdir(parents=True)
    monkeypatch.setattr("reporails_cli.core.platform.config.run_context.get_global_cache_dir", lambda: cache)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon.stop_daemon", lambda transport, run: False)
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
