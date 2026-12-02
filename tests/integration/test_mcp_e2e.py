"""End-to-end MCP tool tests — exercise all tools through the server dispatch layer.

Covers the trimmed 0.5.11 surface:
  - Tool listing: validate / preflight / explain present (no score, no heal)
  - validate: returns JSON with findings, tier, per-finding category, surface category_breakdown
  - preflight: returns workflow-ordered rules + Pass / Fail blocks
  - explain: returns rule details or error for unknown rules
  - Circuit breaker: content-aware mtime tracking (safety net for runaway loops)
  - Unknown tool: returns error
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config.run_context import RunContext
from tests.fake_models import no_models
from tests.fake_ruleset_map import fake_map

# ---------------------------------------------------------------------------
# Skip markers
# ---------------------------------------------------------------------------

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

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _rules_installed() -> bool:
    from reporails_cli.core.platform.config.config import get_rules_path

    return (get_rules_path() / "core").exists()


requires_rules = pytest.mark.skipif(
    not _rules_installed(),
    reason="Rules framework not installed",
)


def _run_async(coro: Any) -> Any:
    """Run an async function synchronously."""
    return asyncio.run(coro)


def _call_tool(name: str, arguments: dict[str, Any]) -> str:
    """Call an MCP tool and return the text content."""
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import CallToolResult, TextContent

    from reporails_cli.interfaces.mcp.server import build_server

    mcp_server = build_server(no_models())

    try:
        result = _run_async(mcp_server.call_tool(name, arguments or {}))
    except ToolError as exc:
        return json.dumps({"error": str(exc)})
    assert isinstance(result, CallToolResult)
    content = list(result.content) or [TextContent(type="text", text=json.dumps(result.structured_content or {}))]
    assert len(content) == 1
    return content[0].text


def _bounded_reply(path: Path) -> dict[str, Any]:
    """The bounded `validate` payload as data: a reply with a `preservation` block is served as
    the text view, so the wiring tests read the payload the view is rendered from."""
    from reporails_cli.interfaces.mcp.server import _run_validate

    return _run_async(
        _run_validate(
            str(path),
            False,
            None,
            path if path.is_dir() else path.parent,
            no_models(),
            run=RunContext(git_check_ignore()),
        )
    )


# ---------------------------------------------------------------------------
# Structured output (mcp 2.x) — validate returns structuredContent, not just text
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Tool listing
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# validate tool
# ---------------------------------------------------------------------------

# Shell-out patterns that must NEVER appear in validate output.
_SHELL_OUT_PATTERNS = [
    "via Bash",
    "via bash",
    "ails judge .",
    "ails judge",
    "npx ",
    "run this command",
    "shell command",
    "bash -c",
    "subprocess",
    "terminal",
]


class TestValidateTool:
    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @pytest.mark.subsys_api
    def test_missing_rules_folder_names_what_is_missing_and_what_to_do(self, tmp_path: Path) -> None:
        """When the rules folder holds no `core` rules, validate returns a structured
        `needs_install` payload that names the folder and says to reinstall the package or fix
        `framework_path`, and does not point at a rules download."""
        with patch.object(RunContext, "is_initialized", return_value=False):
            text = _call_tool("validate", {"path": str(tmp_path)})
        data = json.loads(text)
        assert data.get("needs_install") is True
        assert "reinstall reporails-cli" in data["message"]
        assert "framework_path" in data["message"]
        assert "ails install" not in text
        assert "download" not in text


# ---------------------------------------------------------------------------
# preflight tool
# ---------------------------------------------------------------------------


def _skills_project(root: Path) -> Path:
    """A Claude project with a root file, two skills and an agent."""
    (root / "CLAUDE.md").write_text("# Project\n\nRun `pytest` before committing.\n")
    for name in ("backlog", "release"):
        skill = root / ".claude" / "skills" / name / "SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_text(f"# {name}\n\nUse this skill for {name} work.\n")
    agent = root / ".claude" / "agents" / "reviewer.md"
    agent.parent.mkdir(parents=True)
    agent.write_text("# Reviewer\n\nReview the diff.\n")
    return root


def _location(order: int, kind: str, element: str, files: list[str]) -> dict:
    return {
        "order": order,
        "element": element,
        "kind": kind,
        "loading": "",
        "files": files,
        "importance": "conditional",
        "findings": [],
        "relations": [],
    }


# ---------------------------------------------------------------------------
# explain tool
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Unknown tool
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Circuit breaker — content-aware mtime tracking
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# `full=true` is memoized and excluded from the circuit breaker
# ---------------------------------------------------------------------------


class TestFullMemoization:
    """`validate` → `validate(full=true)` → `validate` must not trip the breaker, and the
    underlying pipeline must run only once across the sequence — the bounded response's own
    hint tells the caller to make exactly the `full=true` follow-up call, so it must not read
    as "no progress" or force a second server lint."""

    def _reset_states(self) -> None:
        from reporails_cli.interfaces.mcp import server

        server.validate_states.clear()

    def setup_method(self) -> None:
        self._reset_states()

    def teardown_method(self) -> None:
        self._reset_states()

    @pytest.mark.e2e
    @pytest.mark.subsys_cli_ux
    @pytest.mark.subsys_api
    @requires_rules
    def test_full_followup_is_memoized_and_does_not_trip_the_breaker(self, level2_project: Path, monkeypatch) -> None:
        from reporails_cli.interfaces.mcp import server

        calls = {"n": 0}
        real_run_pipeline_for_path = server.run_pipeline_for_path

        def counting_run_pipeline_for_path(
            path: str, full: bool = False, named: frozenset[Path] = frozenset(), **kwargs: Path
        ):
            calls["n"] += 1
            return real_run_pipeline_for_path(path, full, named, **kwargs)

        monkeypatch.setattr(server, "run_pipeline_for_path", counting_run_pipeline_for_path)

        text1 = _call_tool("validate", {"path": str(level2_project)})
        text2 = _call_tool("validate", {"path": str(level2_project), "full": True})
        text3 = _call_tool("validate", {"path": str(level2_project)})

        for text in (text1, text2, text3):
            data = json.loads(text)
            assert data.get("error") != "circuit_breaker", data

        assert calls["n"] == 1, f"the pipeline must run once across the sequence, ran {calls['n']} times"


# ---------------------------------------------------------------------------
# Tool helpers (tools.py) — direct sync tests
# ---------------------------------------------------------------------------


class TestDisplayScoreHelper:
    """`display_score` must pick the `per_file_analysis` entry whose normalized path IS
    the target file, never entry 0 blindly — `generic_scanning` can join `@`-imported files
    into the scored set ahead of the target."""

    @staticmethod
    def _fa(file: str, score: float | None) -> Any:
        from reporails_cli.core.platform.dto.diagnostics import FileAnalysis

        return FileAnalysis(file=file, display_score=score)

    @pytest.mark.e2e
    @pytest.mark.subsys_server
    def test_falls_back_to_quality_only_when_the_target_has_no_entry(self, tmp_path: Path) -> None:
        from reporails_cli.core.pipeline.check_one import display_score

        target = tmp_path / "CLAUDE.md"
        target.write_text("# Project\n")
        other = tmp_path / "other.md"

        result = SimpleNamespace(
            per_file_analysis=(self._fa(str(other), 9.9),),
            quality=SimpleNamespace(display_score=6.5),
        )

        assert display_score(result, target, RunContext().home().anchors(tmp_path)) == 6.5


# ---------------------------------------------------------------------------
# remedy_brief serves one location's rewrite brief from the last validate's payload
# ---------------------------------------------------------------------------


class TestRemedyBrief:
    """`remedy_brief(path, location)` reads the last `validate(path)`'s stored workflow and
    scan root, resolves the location's files, and returns its rewrite brief — never running
    `validate`'s own pipeline for `path` or moving its circuit-breaker counters."""

    def setup_method(self) -> None:
        from reporails_cli.interfaces.mcp import server

        server.validate_states.clear()

    teardown_method = setup_method

    @staticmethod
    def _payload() -> dict:
        return {
            "tier": "pro",
            "stats": {},
            "files": {"CLAUDE.md": {"count": 1, "findings": []}},
            "workflow": {
                "preservation_contract": "stand-in contract",
                "summary": "s",
                "escape": "e",
                "locations": [
                    {
                        "order": 1,
                        "element": "CLAUDE.md",
                        "kind": "main",
                        "loading": "session_start",
                        "files": ["CLAUDE.md"],
                        "importance": "gate_mover",
                        "findings": [
                            {
                                "rule": "CORE:C:0042",
                                "file": "CLAUDE.md",
                                "line": 3,
                                "pi": 0,
                                "message": "m",
                                "remedy": "r",
                            }
                        ],
                        "relations": [],
                    }
                ],
            },
        }

    @pytest.mark.e2e
    @pytest.mark.subsys_server
    @requires_rules
    def test_a_brief_resets_call_count_but_leaves_consecutive_unchanged(self, monkeypatch, tmp_path: Path) -> None:
        """A served brief resets `call_count` every time (the agent is still working the
        loop); `consecutive_unchanged` — the actual no-progress guard — is untouched."""

        from reporails_cli.interfaces.mcp import remedy_brief, server

        stand_in = fake_map()
        monkeypatch.setattr(
            server,
            "run_pipeline_for_path",
            lambda path, full=False, named=frozenset(), **_k: (self._payload(), None, None),
        )
        monkeypatch.setattr(
            remedy_brief, "run_pipeline_for_path", lambda path, full=False, **_k: ({"files": {}}, stand_in, None)
        )
        (tmp_path / "CLAUDE.md").write_text("# Project\n")
        _call_tool("validate", {"path": str(tmp_path)})
        state_before = server.validate_states[server.state_key(str(tmp_path), tmp_path, ())]
        unchanged_before = state_before.consecutive_unchanged

        for _ in range(5):
            reply = json.loads(_call_tool("remedy_brief", {"path": str(tmp_path), "location": 1, "has_guide": True}))
            assert "error" not in reply, reply
            state_after = server.validate_states[server.state_key(str(tmp_path), tmp_path, ())]
            assert (state_after.call_count, state_after.consecutive_unchanged) == (0, unchanged_before)


# ---------------------------------------------------------------------------
# The preservation check reaches `validate(path=<file>)` for a briefed file
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# `validate(path=<file>)` feedback — the file's remaining findings after a rewrite
# ---------------------------------------------------------------------------


def _wf_finding(rule: str, line: int, tier: str = "cosmetic", message: str = "m") -> dict[str, Any]:
    return {"rule": rule, "file": "CLAUDE.md", "line": line, "message": message, "remedy": "r", "impact_tier": tier}


class TestProjectFolder:
    """The server never reads its own working folder: an agent that names no folder is refused."""

    @pytest.mark.e2e
    @pytest.mark.subsys_server
    @pytest.mark.parametrize("tool", ["validate", "prepare", "xray"])
    def test_a_call_that_names_no_folder_is_refused(self, tool: str, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.delenv("AILS_PROJECT_DIR", raising=False)
        monkeypatch.chdir(tmp_path)
        (tmp_path / "CLAUDE.md").write_text("# P\n\nRun tests.\n")
        for arguments in ({}, {"path": "."}, {"path": "CLAUDE.md"}):
            text = _call_tool(tool, arguments)
            data = json.loads(text)
            assert data["error"] == "no_project", (tool, arguments, data)
