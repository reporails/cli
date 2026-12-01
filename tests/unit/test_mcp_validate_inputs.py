"""`validate` serves a stored reply only while nothing the reply depends on has changed."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.mcp import server
from tests.fake_models import no_models


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Path.home() reads USERPROFILE on Windows
    monkeypatch.setattr("reporails_cli.core.platform.config.bootstrap.REPORAILS_HOME", home / ".reporails")
    root = tmp_path / "proj"
    (root / ".claude").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Project\n\nRun the tests with pytest.\n", encoding="utf-8")
    (root / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": []}}), encoding="utf-8")
    server.validate_states.clear()
    monkeypatch.setattr(server, "unserved_or_model_not_ready_error", lambda _run: None)
    return root


@pytest.fixture
def runs(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Every fresh pipeline run, recorded; a cached reply adds nothing."""
    seen: list[int] = []

    async def fake_fresh(
        path: str, tokens: Any, scan_root: Path, state: Any, models: Any, *, run: Any
    ) -> tuple[dict, Any, float]:
        seen.append(1)
        payload = {"files": {}, "stats": {}}
        state.full_payload = payload
        state.scan_root = scan_root
        return payload, None, 0.0

    monkeypatch.setattr(server, "_fresh_validate_payload", fake_fresh)
    monkeypatch.setattr(server, "with_preservation", lambda payload, *a, **k: payload)
    return seen


def _call(project: Path, full: bool = False) -> dict[str, Any]:
    return asyncio.run(
        server._run_validate(str(project), full, None, project, no_models(), run=RunContext(git_check_ignore()))
    )


def _rewrite(path: Path, text: str) -> None:
    """Write `text` and keep the size, so only the content (and its mtime) differs."""
    before = path.stat().st_mtime_ns if path.exists() else 0
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    assert path.stat().st_mtime_ns != before or before == 0


@pytest.mark.unit
@pytest.mark.subsys_server
def test_no_change_is_served_from_the_stored_reply_and_counted(project: Path, runs: list[int]) -> None:
    _call(project)
    _call(project)
    assert len(runs) == 1
    state = next(iter(server.validate_states.values()))
    assert state.consecutive_unchanged == 1
    assert _call(project).get("error") == "circuit_breaker"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_full_repeat_without_change_does_not_count(project: Path, runs: list[int]) -> None:
    _call(project)
    _call(project, full=True)
    assert len(runs) == 1
    assert next(iter(server.validate_states.values())).consecutive_unchanged == 0


@pytest.mark.unit
@pytest.mark.subsys_server
def test_agent_config_edit_gets_a_fresh_reply(project: Path, runs: list[int]) -> None:
    _call(project)
    _rewrite(project / ".claude" / "settings.json", json.dumps({"permissions": {"deny": ["Read(./.env)"]}}))
    reply = _call(project)
    assert reply.get("error") is None
    assert len(runs) == 2
    assert next(iter(server.validate_states.values())).consecutive_unchanged == 0


@pytest.mark.unit
@pytest.mark.subsys_server
def test_edit_inside_one_clock_tick_is_not_missed(project: Path, runs: list[int]) -> None:
    import os

    cfg = project / ".claude" / "settings.json"
    _call(project)
    stat = cfg.stat()
    cfg.write_text(json.dumps({"permissions": {"allow": ["x"]}}), encoding="utf-8")
    os.utime(cfg, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    _call(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_project_config_edit_gets_a_fresh_reply(project: Path, runs: list[int]) -> None:
    _call(project)
    _rewrite(project / ".ails" / "config.yml", "exclude_dirs:\n  - docs\n")
    _call(project)
    assert len(runs) == 2
    _rewrite(project / ".ails" / "config.yml", "exclude_dirs:\n  - src\n")
    _call(project)
    assert len(runs) == 3


@pytest.mark.unit
@pytest.mark.subsys_server
def test_user_config_edit_gets_a_fresh_reply(project: Path, runs: list[int]) -> None:
    _call(project)
    _rewrite(Path.home() / ".reporails" / "config.yml", "disabled_rules:\n  - CLAUDE:S:0001\n")
    _call(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_tier_change_gets_a_fresh_reply(project: Path, runs: list[int]) -> None:
    _rewrite(Path.home() / ".reporails" / "config.yml", "tier: free\n")
    _call(project)
    _call(project)
    assert len(runs) == 1
    _rewrite(Path.home() / ".reporails" / "config.yml", "tier: pro\n")
    _call(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_signing_in_gets_a_fresh_reply(project: Path, runs: list[int], monkeypatch: pytest.MonkeyPatch) -> None:
    _call(project)
    monkeypatch.setenv("AILS_API_KEY", "synthetic-key-value")
    _call(project)
    assert len(runs) == 2
    _call(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_stored_credentials_appearing_gets_a_fresh_reply(project: Path, runs: list[int]) -> None:
    _call(project)
    _rewrite(Path.home() / ".reporails" / "credentials.yml", "api_key: synthetic-key-value\n")
    _call(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_new_config_file_gets_a_fresh_reply(project: Path, runs: list[int]) -> None:
    _call(project)
    _rewrite(project / ".mcp.json", json.dumps({"mcpServers": {}}))
    _call(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_deleted_config_file_gets_a_fresh_reply(project: Path, runs: list[int]) -> None:
    _call(project)
    (project / ".claude" / "settings.json").unlink()
    _call(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_the_key_value_is_not_part_of_the_stored_fingerprint(
    project: Path, runs: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AILS_API_KEY", "synthetic-key-value")
    _call(project)
    state = next(iter(server.validate_states.values()))
    assert "synthetic-key-value" not in state.last_mtime_hash


SUPPORT = Path(".claude") / "skills" / "demo" / "references" / "notes.md"


@pytest.fixture
def mapped(project: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[list[int], list[str]]:
    """A skill with a supporting file; each fresh run reports on the files in `mapped_paths`."""
    skill = project / ".claude" / "skills" / "demo"
    (skill / "references").mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: demo\ndescription: Demo.\n---\n\nSee references/notes.md.\n")
    (project / SUPPORT).write_text("# Notes\n\nKeep the notes short.\n", encoding="utf-8")
    seen: list[int] = []
    mapped_paths: list[str] = []

    async def fake_fresh(
        path: str, tokens: Any, scan_root: Path, state: Any, models: Any, *, run: Any
    ) -> tuple[dict, Any, float]:
        seen.append(1)
        # The supporting file is reported on in the reply but is not one of the map's records.
        payload = {"files": {p: {"findings": []} for p in mapped_paths}, "stats": {}}
        state.full_payload = payload
        state.scan_root = scan_root
        state.last_ruleset_map = SimpleNamespace(files=())
        return payload, state.last_ruleset_map, 0.0

    monkeypatch.setattr(server, "_fresh_validate_payload", fake_fresh)
    monkeypatch.setattr(server, "with_preservation", lambda payload, *a, **k: payload)
    return seen, mapped_paths


def _call_path(path: Path, full: bool = False) -> dict[str, Any]:
    return asyncio.run(
        server._run_validate(
            str(path),
            full,
            None,
            path if path.is_dir() else path.parent,
            no_models(),
            run=RunContext(git_check_ignore()),
        )
    )


@pytest.mark.unit
@pytest.mark.subsys_server
def test_edit_to_a_mapped_supporting_file_is_seen_by_a_file_validate(
    project: Path, mapped: tuple[list[int], list[str]]
) -> None:
    runs, mapped_paths = mapped
    mapped_paths.append(str(SUPPORT))
    _call_path(project / SUPPORT)
    _rewrite(project / SUPPORT, "# Notes\n\nA different, longer text for the notes.\n")
    _call_path(project / SUPPORT)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_edit_to_a_mapped_supporting_file_is_seen_by_a_project_validate(
    project: Path, mapped: tuple[list[int], list[str]]
) -> None:
    runs, mapped_paths = mapped
    mapped_paths.append(str(SUPPORT))
    _call_path(project)
    _call_path(project)
    assert len(runs) == 1
    _rewrite(project / SUPPORT, "# Notes\n\nA different, longer text for the notes.\n")
    _call_path(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_deleted_mapped_supporting_file_is_seen(project: Path, mapped: tuple[list[int], list[str]]) -> None:
    runs, mapped_paths = mapped
    mapped_paths.append(str(SUPPORT))
    _call_path(project)
    (project / SUPPORT).unlink()
    _call_path(project)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_file_target_the_scan_does_not_find_is_covered_before_any_run_maps_it(
    project: Path, mapped: tuple[list[int], list[str]]
) -> None:
    runs, _ = mapped
    _call_path(project / SUPPORT)
    _rewrite(project / SUPPORT, "# Notes\n\nA different, longer text for the notes.\n")
    _call_path(project / SUPPORT)
    assert len(runs) == 2


@pytest.mark.unit
@pytest.mark.subsys_server
def test_unchanged_calls_are_served_and_counted_around_a_mapped_file_edit(
    project: Path, mapped: tuple[list[int], list[str]]
) -> None:
    runs, mapped_paths = mapped
    mapped_paths.append(str(SUPPORT))
    state_of = lambda: next(iter(server.validate_states.values()))  # noqa: E731
    assert "error" not in _call_path(project)
    assert "error" not in _call_path(project)
    assert (len(runs), state_of().consecutive_unchanged) == (1, 1)
    assert _call_path(project).get("error") == "circuit_breaker"
    assert len(runs) == 1
    _rewrite(project / SUPPORT, "# Notes\n\nA different, longer text for the notes.\n")
    assert "error" not in _call_path(project)
    assert (len(runs), state_of().consecutive_unchanged) == (2, 0)
    assert "error" not in _call_path(project)
    assert (len(runs), state_of().consecutive_unchanged) == (2, 1)


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_run_that_maps_more_files_does_not_read_as_a_change_on_the_next_call(
    project: Path, mapped: tuple[list[int], list[str]]
) -> None:
    runs, mapped_paths = mapped
    mapped_paths.append(str(SUPPORT))
    _call_path(project)
    mapped_paths.append("CLAUDE.md")
    _rewrite(project / SUPPORT, "# Notes\n\nA different, longer text for the notes.\n")
    _call_path(project)
    assert len(runs) == 2
    _call_path(project)
    assert len(runs) == 2
    assert next(iter(server.validate_states.values())).consecutive_unchanged == 1


@pytest.fixture
def pipeline_replies(project: Path, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The real `_fresh_validate_payload`, fed by a pipeline stub that answers from a queue."""
    replies: list[dict[str, Any]] = []
    monkeypatch.setattr(
        server, "run_pipeline_for_path", lambda path, full, named=frozenset(), **_k: (replies.pop(0), None, 0.0)
    )
    monkeypatch.setattr(server, "with_preservation", lambda payload, *a, **k: payload)
    return replies


@pytest.mark.unit
@pytest.mark.subsys_server
def test_signed_in_free_reply_is_not_reused_after_an_upgrade(
    project: Path, pipeline_replies: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AILS_API_KEY", "synthetic-key-value")
    free = {"files": {}, "stats": {}, "tier": "free"}
    pro = {"files": {}, "stats": {}, "tier": "pro", "workflow": {"locations": []}}
    pipeline_replies.extend([free, pro])
    assert "workflow" not in _call(project)
    second = _call(project)
    assert second.get("error") is None
    assert second.get("tier") == "pro"
    assert "workflow" in second


@pytest.mark.unit
@pytest.mark.subsys_server
def test_signed_in_free_replies_trip_the_circuit_breaker_on_the_usual_call(
    project: Path, pipeline_replies: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AILS_API_KEY", "synthetic-key-value")
    pipeline_replies.extend({"files": {}, "stats": {}, "tier": "free"} for _ in range(3))
    assert _call(project).get("error") is None
    assert _call(project).get("error") is None
    assert _call(project).get("error") == "circuit_breaker"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_full_follow_up_to_a_free_reply_makes_no_second_run(
    project: Path, pipeline_replies: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AILS_API_KEY", "synthetic-key-value")
    pipeline_replies.append({"files": {}, "stats": {}, "tier": "free"})
    assert _call(project).get("error") is None
    assert _call(project, full=True).get("error") is None
    assert pipeline_replies == []


_BUSY = {"files": {}, "stats": {}, "funnel": {"error": "server_busy", "retryable": True, "retry_after": 10}}


def _state() -> Any:
    return next(iter(server.validate_states.values()))


@pytest.mark.unit
@pytest.mark.subsys_server
def test_retryable_server_error_reply_can_be_retried_on_the_same_file(
    project: Path, pipeline_replies: list[dict[str, Any]]
) -> None:
    ok = {"files": {}, "stats": {}, "tier": "pro"}
    pipeline_replies.extend([_BUSY, _BUSY, ok])
    for _ in range(2):
        reply = _call(project)
        assert reply.get("error") is None
        assert reply["funnel"]["retryable"] is True
    final = _call(project)
    assert final.get("error") is None
    assert "funnel" not in final
    assert pipeline_replies == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_retryable_reply_counts_as_a_call_but_not_as_an_unchanged_repeat(
    project: Path, pipeline_replies: list[dict[str, Any]]
) -> None:
    ok = {"files": {}, "stats": {}, "tier": "pro"}
    pipeline_replies.extend([ok, _BUSY])
    assert _call(project).get("error") is None
    before = _state().call_count
    _rewrite(project / "CLAUDE.md", "# changed\n")
    assert _call(project)["funnel"]["retryable"] is True
    state = _state()
    assert state.call_count == before + 1
    assert state.full_payload is None
    assert state.consecutive_unchanged == 0


@pytest.mark.unit
@pytest.mark.subsys_server
def test_retryable_replies_beyond_the_call_limit_trip_the_breaker(
    project: Path, pipeline_replies: list[dict[str, Any]]
) -> None:
    pipeline_replies.extend([_BUSY] * (server.MAX_CALLS + 1))
    for _ in range(server.MAX_CALLS):
        assert _call(project).get("error") is None
    assert _call(project).get("error") == "circuit_breaker"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_concurrent_calls_result_survives_a_retryable_reply(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_fresh(
        path: str, tokens: Any, scan_root: Path, state: Any, models: Any, *, run: Any
    ) -> tuple[dict, Any, float]:
        # Another validate on the same path completes while this one awaits the server.
        live = next(iter(server.validate_states.values()))
        live.call_count += 2
        live.last_score = 0.7
        live.last_ruleset_map = "other-call-map"
        return dict(_BUSY), None, 0.0

    monkeypatch.setattr(server, "_fresh_validate_payload", fake_fresh)
    monkeypatch.setattr(server, "with_preservation", lambda payload, *a, **k: payload)
    assert _call(project)["funnel"]["retryable"] is True
    state = _state()
    assert state.call_count == 3
    assert (state.last_score, state.last_ruleset_map) == (0.7, "other-call-map")
    assert state.full_payload is None


@pytest.mark.unit
@pytest.mark.subsys_server
def test_funnel_envelope_names_retryable_and_retry_after() -> None:
    from reporails_cli.core.platform.dto.diagnostics import FunnelError
    from reporails_cli.interfaces.mcp.tools import _attach_funnel

    busy = _attach_funnel({}, FunnelError(error="server_busy", reset_in=7), RunContext())
    assert busy["funnel"]["retryable"] is True and busy["funnel"]["retry_after"] == 7
    assert busy["server_error"]["retryable"] is True
    bare = _attach_funnel({}, FunnelError(error="timeout"), RunContext())
    assert bare["funnel"]["retry_after"] == 10
    limit = _attach_funnel({}, FunnelError(error="rate_limit_exceeded"), RunContext())
    assert limit["funnel"]["retryable"] is False and limit["funnel"]["retry_after"] is None


@pytest.mark.unit
@pytest.mark.subsys_server
def test_still_reaching_reply_is_not_cached_and_never_trips_the_breaker(
    project: Path, pipeline_replies: list[dict[str, Any]]
) -> None:
    from reporails_cli.core.platform.dto.diagnostics import STILL_REACHING_MESSAGE, FunnelError
    from reporails_cli.interfaces.mcp.tools import _attach_funnel

    err = FunnelError(error="invalid_api_key", status=401, message=STILL_REACHING_MESSAGE)
    pipeline_replies.extend(_attach_funnel({"files": {}, "stats": {}}, err, RunContext()) for _ in range(3))
    for _ in range(3):
        reply = _call(project)
        assert reply.get("error") is None
        assert STILL_REACHING_MESSAGE in reply["funnel"]["message"]
    assert pipeline_replies == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_validate_target_no_file_was_checked_for_is_reported_with_its_reason(tmp_path: Path) -> None:
    """A folder of images, a folder a setting excludes and a non-markdown file each name their reason."""
    from reporails_cli.interfaces.mcp.validate_targets import read_target_context, validate_target_report

    (tmp_path / "CLAUDE.md").write_text("# P\n", encoding="utf-8")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "logo.png").write_bytes(b"\x89PNG")
    (tmp_path / "prompts").mkdir()
    (tmp_path / "prompts" / "review.md").write_text("# R\n", encoding="utf-8")
    (tmp_path / ".ails").mkdir()
    (tmp_path / ".ails" / "config.yml").write_text("exclude_dirs: [prompts]\n", encoding="utf-8")
    tokens = ("assets", "prompts", "assets/logo.png")
    report = validate_target_report(
        RunContext(), tmp_path, [tmp_path / "CLAUDE.md"], read_target_context(RunContext(), tokens, tmp_path)
    )
    assert {(t.target, t.reason) for t in report.unevaluated} == {
        ("assets", "no_markdown"),
        ("prompts", "excluded"),
        ("assets/logo.png", "not_markdown"),
    }


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_validate_target_of_another_project_is_listed_as_that_projects_file(tmp_path: Path) -> None:
    """A settings file of a project outside the scan root is `other_project`; an image there stays `not_markdown`."""
    from reporails_cli.interfaces.mcp.validate_targets import read_target_context, validate_target_report

    here = tmp_path / "here"
    here.mkdir()
    (here / "CLAUDE.md").write_text("# P\n", encoding="utf-8")
    other = tmp_path / "other"
    (other / ".claude").mkdir(parents=True)
    settings = other / ".claude" / "settings.json"
    settings.write_text("{}\n", encoding="utf-8")
    image = other / "logo.png"
    image.write_bytes(b"\x89PNG")
    tokens = (str(settings), str(image))
    report = validate_target_report(
        RunContext(), here, [here / "CLAUDE.md"], read_target_context(RunContext(), tokens, here)
    )
    assert {(t.target, t.reason) for t in report.unevaluated} == {
        (str(settings), "other_project"),
        (str(image), "not_markdown"),
    }


def _validate(project: Path, targets: list[str]) -> dict[str, Any]:
    return asyncio.run(
        server._run_validate(str(project), True, targets, project, no_models(), run=RunContext(git_check_ignore()))
    )


def _recorded_map(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Spy on the map `validate` builds: the loading of each mapped file's record, by file name."""
    from reporails_cli.core.pipeline import check_one

    loadings: dict[str, str] = {}
    real = check_one.build_scope_map

    def spy(run: Any, scope: Any, daemon: Any, models: Any) -> Any:
        mapped, error = real(run, scope, daemon, models)
        if mapped is not None:
            loadings.update({Path(record.path).name: record.loading for record in mapped.files})
        return mapped, error

    monkeypatch.setattr(check_one, "build_scope_map", spy)
    return loadings


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_server
def test_validate_of_a_file_path_still_checks_a_named_folder(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`validate(path=<file>, targets=[folder])` checks the folder's markdown, as `ails check <file> <folder>` does."""
    (project / "docs").mkdir()
    (project / "docs" / "guide.md").write_text(
        "# Guide\n\nAlways review the code carefully.\nSee [notes](notes.md).\n", encoding="utf-8"
    )
    loadings = _recorded_map(monkeypatch)
    reply = asyncio.run(
        server._run_validate(
            str(project / "CLAUDE.md"), True, ["docs/"], project, no_models(), run=RunContext(git_check_ignore())
        )
    )
    assert loadings.get("guide.md") == "standalone", loadings
    assert reply["not_evaluated"] == []


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_server
def test_validate_checks_a_linked_folder_outside_the_project_as_check_does(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder linked to a folder outside the project is checked for its markdown, not reported as holding none."""
    outside = tmp_path / "outside" / "ext"
    outside.mkdir(parents=True)
    (outside / "notes.md").write_text(
        "# Notes\n\nAlways review the code carefully.\nSee [more](more.md).\n", encoding="utf-8"
    )
    (project / "linked").symlink_to(outside, target_is_directory=True)
    loadings = _recorded_map(monkeypatch)
    reply = _validate(project, ["linked"])
    assert loadings.get("notes.md") == "standalone", loadings
    assert [item for item in reply["not_evaluated"] if item.get("file") == "linked"] == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_validate_says_which_meaning_a_folder_and_capability_word_was_read_as(project: Path) -> None:
    """`prompts` names a folder and a capability of copilot: the reply carries the notice `ails check` prints."""
    (project / "CLAUDE.md").unlink()
    (project / ".github" / "prompts").mkdir(parents=True)
    (project / ".github" / "copilot-instructions.md").write_text("# P\n\nRun the tests.\n", encoding="utf-8")
    (project / ".github" / "prompts" / "plan.prompt.md").write_text("# Plan\n\nAlways plan.\n", encoding="utf-8")
    (project / "prompts").mkdir()
    (project / "prompts" / "review.prompt.md").write_text("# R\n\nAlways review.\n", encoding="utf-8")
    reply = _validate(project, ["prompts"])
    assert "target_clash" in [n.get("id") for n in reply["notices"]], reply["notices"]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_validate_lists_a_capability_the_agent_lacks_instead_of_failing(project: Path) -> None:
    """An unknown capability is listed under `not_evaluated` with `unknown_capability`, as `ails check` lists it."""
    (project / "CLAUDE.md").unlink()
    (project / ".github").mkdir()
    (project / ".github" / "copilot-instructions.md").write_text("# P\n\nRun the tests.\n", encoding="utf-8")
    reply = _validate(project, ["@nosuchthing"])
    assert "error" not in reply, reply
    assert reply["format_version"]
    assert {"kind": "capability", "capability": "@nosuchthing", "reason": "unknown_capability"} in reply[
        "not_evaluated"
    ]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_validate_with_a_path_target_gives_the_findings_ails_check_gives(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`validate(targets=["main", <file>])` and `ails check main <file>` report the same rules for the same file:
    naming a file narrows the run, so a project-wide count bound (`file_count`) is not judged on the narrowed set."""
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.main import app

    shutil.rmtree(project / ".claude")
    (project / ".ails").mkdir()
    (project / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")
    (project / "CLAUDE.md").write_text(
        "# Project\n\nUse `uv run pytest tests/` for every test run in this repository.\n\n"
        "Read [the review prompt](prompts/review.md) before each review.\n",
        encoding="utf-8",
    )
    (project / "prompts").mkdir()
    (project / "prompts" / "review.md").write_text(
        "# Review\n\nAlways run the linter before you comment on a change.\n", encoding="utf-8"
    )
    monkeypatch.chdir(project)
    cli = CliRunner().invoke(app, ["check", "main", "prompts/review.md", "-f", "json", "--offline"])
    assert cli.exit_code in (0, 1), cli.output
    cli_rules = sorted(f["rule"] for f in json.loads(cli.stdout)["files"]["CLAUDE.md"]["findings"])
    reply = _validate(project, ["main", "prompts/review.md"])
    mcp_rules = sorted(f["rule"] for f in reply["files"]["CLAUDE.md"]["findings"])
    assert "CORE:S:0010" not in mcp_rules, mcp_rules
    assert mcp_rules == cli_rules


@pytest.mark.unit
@pytest.mark.subsys_server
def test_validate_lists_a_target_when_the_run_has_no_instruction_file(project: Path) -> None:
    """A project of images and plain markdown: `validate(targets=["assets"])` lists `assets` as `ails check` does."""
    (project / "CLAUDE.md").unlink()
    shutil.rmtree(project / ".claude")
    (project / "assets").mkdir()
    (project / "assets" / "logo.png").write_bytes(b"\x89PNG")
    reply = _validate(project, ["assets"])
    assert {"kind": "file", "file": "assets", "reason": "no_markdown"} in reply["not_evaluated"], reply


@pytest.mark.unit
@pytest.mark.subsys_server
def test_validate_lists_a_target_a_setting_excludes_when_nothing_else_is_left(project: Path) -> None:
    """`exclude_files: ["*.md"]` leaves no instruction file: the named folder is still listed with its reason."""
    shutil.rmtree(project / ".claude")
    (project / ".ails").mkdir()
    (project / ".ails" / "config.yml").write_text('exclude_files: ["*.md"]\n', encoding="utf-8")
    (project / "notes").mkdir()
    (project / "notes" / "a.md").write_text("# A\n", encoding="utf-8")
    reply = _validate(project, ["notes"])
    assert {"kind": "file", "file": "notes", "reason": "excluded"} in reply["not_evaluated"], reply


@pytest.mark.unit
@pytest.mark.subsys_server
def test_validate_of_a_capability_on_a_two_agent_project_names_the_agents_as_ails_check_does(project: Path) -> None:
    """Claude and Codex with no default agent: `skills` is ambiguous, so `validate` refuses as `ails check skills`
    exits 2, naming the agents and how to pick one."""
    (project / ".codex").mkdir()
    (project / ".codex" / "config.toml").write_text('model = "x"\n', encoding="utf-8")
    (project / "AGENTS.md").write_text("# Agents\n\nRun the tests with pytest.\n", encoding="utf-8")
    for root, name in ((".claude/skills", "deploy"), (".agents/skills", "release")):
        skill = project / root / name / "SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_text(f"---\nname: {name}\ndescription: Does {name}.\n---\n\nDo {name}.\n", encoding="utf-8")
    reply = _validate(project, ["skills"])
    assert reply.get("error") == "multiple_agents", reply
    assert "claude" in reply["message"] and "codex" in reply["message"]
    # `validate` takes no agent argument: the only way to pick one is the project's `default_agent`.
    assert "default_agent" in reply["message"] and "--agent" not in reply["message"]
    assert "files" not in reply


@pytest.mark.unit
@pytest.mark.subsys_server
def test_validate_reads_the_targets_and_the_agents_once(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """One `validate` call reads its targets and detects the agents for them once, not once per use."""
    from reporails_cli.interfaces.mcp import validate_targets

    (project / "docs").mkdir()
    (project / "docs" / "guide.md").write_text("# Guide\n\nRun the tests.\n", encoding="utf-8")
    reads: list[int] = []
    detections: list[int] = []
    real_read, real_detect = validate_targets.read_targets, validate_targets.detect_agents
    monkeypatch.setattr(validate_targets, "read_targets", lambda *a, **k: (reads.append(1), real_read(*a, **k))[1])
    monkeypatch.setattr(
        validate_targets, "detect_agents", lambda *a, **k: (detections.append(1), real_detect(*a, **k))[1]
    )
    _validate(project, ["docs"])
    assert (len(reads), len(detections)) == (1, 1)


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_server
def test_validate_of_a_file_target_scores_and_maps_only_that_file(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`validate(targets=["prompts/review.md"])` covers that file alone, as `ails check prompts/review.md` does:
    the project's `CLAUDE.md` is neither mapped nor scored beside it."""
    (project / "prompts").mkdir()
    (project / "prompts" / "review.md").write_text("# Review\n\nAlways run the linter.\n", encoding="utf-8")
    loadings = _recorded_map(monkeypatch)
    _validate(project, ["prompts/review.md"])
    assert set(loadings) == {"review.md"}, loadings


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_server
def test_validate_of_two_targets_maps_only_those_files(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`validate(targets=["docs", "prompts/review.md"])` covers the folder's files and that file only."""
    (project / "docs").mkdir()
    (project / "docs" / "guide.md").write_text("# Guide\n\nRun the tests.\n", encoding="utf-8")
    (project / "prompts").mkdir()
    (project / "prompts" / "review.md").write_text("# Review\n\nAlways run the linter.\n", encoding="utf-8")
    loadings = _recorded_map(monkeypatch)
    _validate(project, ["docs", "prompts/review.md"])
    assert set(loadings) == {"guide.md", "review.md"}, loadings
