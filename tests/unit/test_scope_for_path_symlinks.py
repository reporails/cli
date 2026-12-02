"""A folder check keeps an instruction file that is a symlink into another folder."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.pipeline import check_one
from reporails_cli.core.platform.config.run_context import RunContext

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]


def _no_fetch(url: str, *, headers: object, timeout: float, follow_redirects: bool) -> object:
    raise AssertionError(f"the model host must not be reached: {url}")


def _ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: True)
    monkeypatch.setattr(check_one, "model_refusal", lambda _run, _fetch: None)


def test_one_predicate_decides_whether_a_run_is_targeted() -> None:
    """A re-rooted run, a named file or folder and a single file are targeted; the whole project is not."""
    root, other = Path("/p"), Path("/q")
    assert not check_one.is_targeted_run(root, root, single_file=None, narrowed=False)
    assert check_one.is_targeted_run(other, root, single_file=None, narrowed=False)
    assert check_one.is_targeted_run(root, root, single_file=root / "a.md", narrowed=False)
    assert check_one.is_targeted_run(root, root, single_file=None, narrowed=True)
