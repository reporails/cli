"""Red-first tests for the MCP discovery/map head sharing the CLI pipeline.

Mapper invocation: the MCP `build_map` must route through the shared
`map_instruction_files` warm path (daemon + whole-map cache), not a cold in-process
`map_ruleset`. Agent filter: MCP `_discover_files` must discover against the
`resolve_agent_filters` `filtered` list — the resolved, exclude-filtered agent set the CLI
check flow uses — not the raw detected list.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.pipeline import check_one
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.results import MapperConfig
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models

pytestmark = [pytest.mark.unit, pytest.mark.subsys_map]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_build_map_routes_through_shared_warm_path(monkeypatch):
    """Surface 2: `build_map` calls the shared `map_instruction_files` builder."""
    seen = {}

    def fake_map(_run, target, files, **_kw):
        seen["target"] = target
        seen["files"] = list(files)
        return "SENTINEL_MAP"

    monkeypatch.setattr("reporails_cli.core.pipeline.check_one.map_instruction_files", fake_map)

    ruleset_map, mapper_error = check_one.build_map(
        RunContext(),
        Path("/proj"),
        [Path("/proj/CLAUDE.md")],
        MapperConfig(),
        daemon=FakeDaemonTransport(),
        models=no_models(),
        standalone=frozenset(),
    )

    assert ruleset_map == "SENTINEL_MAP", "MCP must map via the shared warm path, not a cold map_ruleset"
    assert mapper_error is None
    assert seen["target"] == Path("/proj")
    assert seen["files"] == [Path("/proj/CLAUDE.md")]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_build_map_keeps_the_swallowed_exception_text_for_its_caller(monkeypatch):
    """REGRESSION: `build_map` still logs a swallowed `RuntimeError`/`ImportError` (unchanged),
    but must also hand its text back to the caller instead of only a bare `None` — the live
    concurrency defect surfaced to an MCP client as a generic "produced no map" because the
    real cause (a mapper exception) reached nowhere past `logger.warning`."""

    def raising_map(*_a, **_kw):
        raise RuntimeError("dictionary changed size during iteration")

    monkeypatch.setattr("reporails_cli.core.pipeline.check_one.map_instruction_files", raising_map)

    ruleset_map, mapper_error = check_one.build_map(
        RunContext(),
        Path("/proj"),
        [Path("/proj/CLAUDE.md")],
        MapperConfig(),
        daemon=FakeDaemonTransport(),
        models=no_models(),
        standalone=frozenset(),
    )

    assert ruleset_map is None
    assert mapper_error == "RuntimeError: dictionary changed size during iteration"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_discover_files_discovers_against_filtered_agents(monkeypatch, tmp_path):
    """Surface 4: discovery narrows against the resolved `filtered` set, not raw detected."""
    sentinel_filtered = ["FILTERED_AGENT"]
    captured = {}

    monkeypatch.setattr(
        "reporails_cli.core.pipeline.mapping.detect_agents",
        lambda _r, _t: ["RAW_DETECTED_AGENT"],
    )
    monkeypatch.setattr(
        "reporails_cli.core.pipeline.mapping.resolve_agent_filters",
        lambda *_a, **_k: ("claude", False, False, sentinel_filtered),
    )

    def fake_get_all(_run, target, agents=None):
        captured["agents"] = agents
        return [tmp_path / "CLAUDE.md"]

    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.get_all_scannable_files", fake_get_all)

    filter_agents, agent, *_ = check_one.discover_files(RunContext(), tmp_path)

    assert captured["agents"] == sentinel_filtered, "discovery must key off the filtered agent set"
    assert filter_agents == sentinel_filtered
    assert agent == "claude"


@pytest.mark.unit
@pytest.mark.subsys_map
def test_prepare_and_validate_map_the_same_files_for_a_named_left_out_file(monkeypatch, tmp_path):
    """A file named in `targets` that the config leaves out is mapped by `prepare` exactly as by `validate`."""
    import asyncio

    from reporails_cli.core.platform.dto.platform import CombinedResult
    from reporails_cli.interfaces.mcp import server
    from reporails_cli.interfaces.mcp.prepare import prepare_for_path

    project = tmp_path / "proj"
    (project / "packages" / "x").mkdir(parents=True)
    (project / ".ails").mkdir()
    (project / ".ails" / "config.yml").write_text("exclude_dirs: [packages]\n", encoding="utf-8")
    (project / "CLAUDE.md").write_text("# Root\n\nAlways run the tests.\n", encoding="utf-8")
    (project / "packages" / "x" / "CLAUDE.md").write_text("# X\n\nAlways run the tests.\n", encoding="utf-8")
    seen: list[tuple[Path, list[Path]]] = []

    def capture(_run, target, files, **_kw):
        seen.append((target, sorted(files)))

    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: True)
    monkeypatch.setattr(check_one, "model_refusal", lambda _run, _fetch: None)
    monkeypatch.setattr(check_one, "map_instruction_files", capture)
    monkeypatch.setattr(check_one, "check_and_assemble", lambda *_a, **_k: (CombinedResult(), None))
    tokens = ("packages/x/CLAUDE.md",)

    asyncio.run(
        server._fresh_validate_payload(
            str(project), tokens, project, server.CircuitState(), no_models(), run=RunContext()
        )
    )
    prepare_for_path(RunContext(), str(project), list(tokens), project, no_models())

    assert len(seen) == 2
    assert seen[0] == seen[1]
    assert {p.resolve() for p in seen[1][1]} >= {(project / "packages" / "x" / "CLAUDE.md").resolve()}
