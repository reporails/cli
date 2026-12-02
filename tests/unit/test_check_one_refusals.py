"""A refusal `check_one` builds always carries a sentence for the user; MCP formatter errors surface."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.pipeline import check_one
from reporails_cli.core.pipeline.check_one import check_path
from reporails_cli.core.platform.adapters.server_lint import ServerLint
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import Refusal
from reporails_cli.interfaces.mcp import tools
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


def test_unknown_agent_refusal_names_the_agent(project: Path) -> None:
    (project / ".ails" / "config.yml").write_text("default_agent: codx\n", encoding="utf-8")
    refusal = _refused(project)
    assert refusal.kind == "unknown_agent"
    assert refusal.text == "Unknown agent: codx"
    assert tools.refusal_payload(refusal, RunContext())["error"] == "Unknown agent: codx"


def test_empty_project_refusal_names_the_folder(project: Path) -> None:
    refusal = _refused(project)
    assert refusal.kind == "empty_project"
    assert refusal.text == f"No instruction files found in {project.resolve()}"


def test_failed_refusal_is_never_empty(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_run: object, _scope: object, _lint: object, _daemon: object, _models: object) -> None:
        raise ValueError

    monkeypatch.setattr(check_one, "check_scope", boom)
    (project / "CLAUDE.md").write_text("# P\n\nRun tests.\n", encoding="utf-8")
    assert _refused(project).text
