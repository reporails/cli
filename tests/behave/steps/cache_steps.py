"""Step definitions for the `ails cache clear` behavioral demonstrations.

A real `ails check` fills a scratch home's cache with maps; the REAL `ails cache clear` console
script then runs against that home. The models, the settings and the sign-in are hashed before
and after to show nothing but the maps went.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from behave import given, then, when  # type: ignore[import-untyped]
from support import build_project, daemon_started, run_ails, write_claude

_MAP_NAMES = ("map-cache.json", "map-atoms", "full-map")
_CLAUDE = "# Rules\n\n- Always run `pytest -q` before every commit.\n- Never commit secrets.\n"


def _cache(context) -> Path:
    return context.home / ".reporails" / "cache"


def _kept_files(context) -> dict[str, str]:
    """Digest of every file the clear must leave alone: models, settings, sign-in, packages."""
    root = context.home / ".reporails"
    paths = [root / "config.yml", root / "credentials.yml"]
    for folder in (_cache(context) / "models", root / "packages"):
        paths += [p for p in folder.rglob("*") if p.is_file()] if folder.is_dir() else []
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}


def _seed_settings(context) -> None:
    root = context.home / ".reporails"
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.yml").write_text("default_agent: claude\n", encoding="utf-8")
    (root / "credentials.yml").write_text("token: not-a-real-token\n", encoding="utf-8")


@given('a home holding the maps of an "ails check" run')
def step_home_with_maps(context) -> None:
    _seed_settings(context)
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)
    checked = run_ails(context.project, "check", "--format", "json", home=context.home)
    assert checked.returncode in (0, 1), checked.stderr
    stored = [name for name in _MAP_NAMES if (_cache(context) / name).exists()]
    assert stored, f"the check left no map under {_cache(context)}: {sorted(p.name for p in _cache(context).iterdir())}"
    context.kept_before = _kept_files(context)


@given("a home holding no maps")
def step_home_without_maps(context) -> None:
    _seed_settings(context)
    context.project = build_project(context.tmpdir)
    context.kept_before = _kept_files(context)


@when('I run the cache command "{command}"')
def step_run_cache(context, command: str) -> None:
    parts = command.split()
    assert parts[0] == "ails", command
    context.result = run_ails(context.project, *parts[1:], home=context.home)


@then("the cache command exits 0")
def step_exit_zero(context) -> None:
    assert context.result.returncode == 0, context.result.stdout + context.result.stderr


@then("the cache command output reports the space freed")
def step_space_freed(context) -> None:
    assert " freed" in context.result.stdout, context.result.stdout


@then('the cache command output says "{text}"')
def step_says(context, text: str) -> None:
    assert text in context.result.stdout, context.result.stdout


@then("no map file or folder is left in the cache folder")
def step_maps_gone(context) -> None:
    left = [name for name in _MAP_NAMES if (_cache(context) / name).exists()]
    assert not left, left


@then("the analysis daemon is not running")
def step_daemon_stopped(context) -> None:
    assert not daemon_started(context.home)


@then("the models and the settings are unchanged")
def step_kept(context) -> None:
    assert _kept_files(context) == context.kept_before


@given("a map shard folder that cannot be written")
def step_unwritable_shards(context) -> None:
    assert os.geteuid() != 0, "a read-only folder does not stop root"
    shards = [p for p in (_cache(context) / "map-atoms").rglob("*") if p.is_dir()]
    assert shards, "the check stored no shard folder"
    context.locked = shards[0]
    context.locked.chmod(0o500)
    context.add_cleanup(context.locked.chmod, 0o700)


@then("the cache command exits 1")
def step_exit_one(context) -> None:
    assert context.result.returncode == 1, context.result.stdout + context.result.stderr


@then("the cache command output names the shard that stayed")
def step_names_shard(context) -> None:
    assert f"Could not remove {context.locked}" in " ".join(context.result.stdout.split()), context.result.stdout


@then("the cache command output shows no traceback")
def step_no_traceback(context) -> None:
    assert "Traceback" not in context.result.stdout + context.result.stderr


@then("the whole-map folder is gone")
def step_full_map_gone(context) -> None:
    assert not (_cache(context) / "full-map").exists()
