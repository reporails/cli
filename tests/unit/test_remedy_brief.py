"""`remedy_brief(path, location)` — the full rewrite brief for one workflow location.

`remedy_brief.remedy_brief_tool` builds the brief from an already-resolved location dict (as the
stored `validate` payload carries it, already relative-pathed) and a scan root; it runs the
same single-file pipeline `validate(path=<file>)` runs for each of the location's files.
`server._serve_remedy_brief` is the thin state-lookup wrapper: `no_workflow` / `workflow_requires_pro` /
`location_not_found` structured errors, and a served brief resets the path's call count.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.mcp import remedy_brief, server
from tests.fake_models import no_models
from tests.fake_ruleset_map import fake_map

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]

CONTRACT = "Keep every instruction as written; stand-in for the server's text."


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every brief here runs offline, whatever server the shell points at."""
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")


def _rules_installed() -> bool:
    from reporails_cli.core.platform.config.config import get_rules_path

    return (get_rules_path() / "core").exists()


requires_rules = pytest.mark.skipif(not _rules_installed(), reason="Rules framework not installed")

_has_onnx_model = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "reporails_cli"
    / "bundled"
    / "models"
    / "minilm-l6-v2"
    / "onnx"
    / "model.onnx"
).exists()
requires_model = pytest.mark.skipif(not _has_onnx_model, reason="Bundled ONNX model not available")


def _fake_map(files: tuple[Any, ...] = ()) -> Any:
    """A minimal stand-in for a mapper `RulesetMap` — `_brief_file_entry` only reads `.atoms`
    (via `atoms_for_file`) and `.files` (via `_file_loading` / `_file_agent`)."""
    return fake_map((), files)


def _main_location(files: list[str]) -> dict[str, Any]:
    return {
        "order": 1,
        "element": "CLAUDE.md",
        "kind": "main",
        "loading": "session_start",
        "files": files,
        "importance": "gate_mover",
        "findings": [
            {
                "rule": "CORE:C:0042",
                "file": "CLAUDE.md",
                "line": 3,
                "pi": 0,
                "message": "Vague instruction.",
                "remedy": "Name it.",
            }
        ],
        "relations": [
            {
                "rule": "CORE:C:0044",
                "file": "CLAUDE.md",
                "line": 5,
                "partner_file": "skills/deploy/SKILL.md",
                "partner_line": 2,
                "message": "Repeats its partner.",
                "remedy": "Delete it here.",
            }
        ],
    }


# ---------------------------------------------------------------------------
# `server._serve_remedy_brief` — state lookup, structured errors, breaker safety
# ---------------------------------------------------------------------------


def setup_module() -> None:
    server.validate_states.clear()


def teardown_module() -> None:
    server.validate_states.clear()


@pytest.mark.unit
@pytest.mark.subsys_server
def test_location_not_found_names_the_count(tmp_path: Path) -> None:
    server.validate_states.clear()
    payload = {
        "workflow": {"preservation_contract": CONTRACT, "locations": [{"order": 1, "kind": "main", "files": []}]}
    }
    server.validate_states[server.state_key(str(tmp_path), tmp_path, ())] = server.CircuitState(
        full_payload=payload, scan_root=tmp_path
    )

    reply = server._serve_remedy_brief(
        RunContext(), str(tmp_path), 9, has_guide=True, project_root=tmp_path, models=no_models()
    )

    assert reply == {
        "error": "location_not_found",
        "message": "The workflow has no location 9; it has 1.",
    }


@pytest.mark.unit
@pytest.mark.subsys_server
def test_only_the_lines_a_line_leaving_op_removes_are_deletable() -> None:
    from reporails_cli.core.heal.plan import leaving_lines
    from reporails_cli.core.platform.dto.heal_plan import Edit, Plan, Slot

    plan = Plan(
        (Edit("a.md", 4, "x", None, "dedupe", "R"), Edit("a.md", 6, "y", "z", "code", "R")),
        (
            Slot("a.md", 8, None, "dedupe", "R", "w", "line"),
            Slot("a.md", 9, None, "keep-cut", "R", "w", "line"),
            Slot("a.md", 10, None, "elaborate", "R", "w", "line"),
        ),
    )
    assert leaving_lines(plan) == {4, 8, 9}


# ── findings from review: the real brief path ────────────────────────────


def _atom(file: Path, line: int, text: str, pi: int = 0, fmt: str = "prose") -> Any:
    return SimpleNamespace(
        line=line,
        position_index=pi,
        text=text,
        charge_value=0,
        named_tokens=["foo"],
        embedding_int8=None,
        unformatted_code=[],
        kind="excitation",
        role="",
        file_path=str(file),
        format=fmt,
        heading_context="",
        scope_conditional=False,
        negative_heading=False,
        plain_text=text,
        modality="none",
        slots=None,
        lead_in="",
        list_depth=0,
        imported_from="",
        imported_line=0,
    )


def _op_location(op: str, line: int, expect: dict[str, Any]) -> dict[str, Any]:
    return {
        "order": 1,
        "element": "CLAUDE.md",
        "kind": "main",
        "loading": "session_start",
        "files": ["CLAUDE.md"],
        "importance": "gate_mover",
        "findings": [{"rule": "CORE:C:0058", "file": "CLAUDE.md", "line": line, "pi": 0, "op": op, "expect": expect}],
        "relations": [],
    }


def _brief_with(monkeypatch, tmp_path: Path, text: str, atoms: list[Any], location: dict[str, Any]) -> dict[str, Any]:
    (tmp_path / "CLAUDE.md").write_text(text, encoding="utf-8")
    built_map = fake_map(atoms)
    monkeypatch.setattr(
        remedy_brief, "run_pipeline_for_path", lambda path, full=False, **_k: ({"files": {}}, built_map, None)
    )
    return remedy_brief.build_remedy_brief(
        RunContext(), location, tmp_path, built_map, preservation_contract=CONTRACT, models=no_models()
    )


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_workflow_without_a_contract_is_refused(tmp_path: Path) -> None:
    server.validate_states.clear()
    payload = {"workflow": {"locations": [{"order": 1, "kind": "other", "files": []}]}}
    server.validate_states[server.state_key(str(tmp_path), tmp_path, ())] = server.CircuitState(
        full_payload=payload, scan_root=tmp_path
    )

    reply = server._serve_remedy_brief(
        RunContext(), str(tmp_path), 1, has_guide=True, project_root=tmp_path, models=no_models()
    )

    assert reply["error"] == "contract_missing"
    server.validate_states.clear()
