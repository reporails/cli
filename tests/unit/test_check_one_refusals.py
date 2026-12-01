"""A refusal `check_one` builds always carries a sentence for the user; MCP formatter errors surface."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.mapper import model_fetch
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


def test_path_not_found_and_rules_missing_carry_a_sentence(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _refused(project / "nope").text.startswith("Path not found: ")
    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: False)
    missing = _refused(project)
    assert missing.kind == "rules_missing"
    assert "reinstall reporails-cli" in missing.text
    assert tools.refusal_payload(missing, RunContext()) == {"needs_install": True, "message": missing.text}


def test_model_not_ready_refusals_carry_a_sentence_and_mcp_keeps_its_own_wording(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.undo()
    monkeypatch.setattr(check_one, "models_present", lambda _p: False)
    monkeypatch.setattr(model_fetch, "download_in_progress", lambda _run: True)
    downloading = check_one.model_refusal(RunContext(), _no_fetch)
    assert downloading is not None and downloading.kind == "model_downloading"
    assert downloading.text and "validate" not in downloading.text
    assert "Call validate again" in str(tools.refusal_payload(downloading, RunContext())["message"])


def test_failed_refusal_is_never_empty(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_run: object, _scope: object, _lint: object, _daemon: object, _models: object) -> None:
        raise ValueError

    monkeypatch.setattr(check_one, "check_scope", boom)
    (project / "CLAUDE.md").write_text("# P\n\nRun tests.\n", encoding="utf-8")
    assert _refused(project).text


def test_mcp_does_not_swallow_a_formatter_error(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (project / "CLAUDE.md").write_text("# P\n\nRun tests.\n", encoding="utf-8")
    monkeypatch.setattr(tools, "check_path", lambda *_a, **_k: object())

    def bad(_run: object, _checked: object, full: bool = False, **_kw: object) -> None:
        raise ValueError("formatter bug")

    monkeypatch.setattr(tools, "format_run", bad)
    with pytest.raises(ValueError, match="formatter bug"):
        tools.run_pipeline_for_path(str(project), project_root=project, run=RunContext(), models=no_models())
