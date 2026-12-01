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
