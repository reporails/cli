"""A refusal `check_one` builds always carries a sentence for the user; MCP formatter errors surface."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.pipeline import check_one
from reporails_cli.core.pipeline.check_one import check_path
from reporails_cli.core.platform.adapters.server_lint import ServerLint
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import Refusal
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]


def _no_fetch(url: str, *, headers: object, timeout: float, follow_redirects: bool) -> object:
    raise AssertionError(f"the model host must not be reached: {url}")


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "proj"
    (root / ".ails").mkdir(parents=True)
    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: True)
    monkeypatch.setattr(check_one, "model_refusal", lambda _run, _fetch: None)
    return root


def _refused(path: Path) -> Refusal:
    refusal = check_path(
        str(path),
        path if path.is_dir() else path.parent,
        lint=ServerLint("free", None),
        run=RunContext(),
        fetch=_no_fetch,
        daemon=FakeDaemonTransport(),
        models=no_models(),
    )
    assert isinstance(refusal, Refusal)
    return refusal
