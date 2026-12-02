"""`ails cache clear` on cache shapes a link or a stray file can produce."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner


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
