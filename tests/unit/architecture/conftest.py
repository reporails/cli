"""One typed mypy build of the real package, shared by every architecture module that reads it."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from call_shape import TypedBuild, typed_build  # noqa: E402


@pytest.fixture(scope="session")
def real_typed_build() -> TypedBuild:
    """The one mypy build (types and trees kept) of `src/reporails_cli` and the maintainer scripts."""
    return typed_build(ROOT / "src" / "reporails_cli", ROOT / "pyproject.toml")


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Put every test that reads the typed build in one xdist group, so one worker holds the build (about 1 GB)
    instead of each worker whose share of the suite reaches one of these tests. `--dist loadgroup` in the
    pytest options makes xdist honour the group. `tryfirst` makes the mark exist before xdist's own hook
    suffixes node ids with `@<group>`; added after it, the mark groups nothing."""
    for item in items:
        if "real_typed_build" in getattr(item, "fixturenames", ()):
            item.add_marker(pytest.mark.xdist_group("typed_build"))
