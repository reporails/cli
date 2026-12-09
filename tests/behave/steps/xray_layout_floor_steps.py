"""Step definitions for the x-ray page layout floor: clipped text, broken words and overlapping cards."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from behave import given, then  # type: ignore[import-untyped]
from steps.xray_fix_steps import _eight_more_files, _eight_tracks
from steps.xray_panels_steps import PANELS_VIEW, _earlier_basis, _long_name

SCRIPT = Path(__file__).resolve().parents[1] / "xray_layout_floor.mjs"
WIDTHS = (1280, 1920)
JS = Path(__file__).resolve().parents[3] / "src" / "reporails_cli" / "bundled" / "xray" / "js"
DENSE = (
    "the served view is dense: both source columns full, eight tracked tools, "
    "a long own context label and a long agent name"
)


def _registered_kinds() -> set[str]:
    """The details kinds the page registers, read from the page's own source."""
    found = {m for f in JS.rglob("*.js") for m in re.findall(r"registerPeek\('(\w+)'", f.read_text(encoding="utf-8"))}
    assert len(found) >= 11, found
    return found


def _hook_group_and_workflow(view: dict) -> None:
    """A hook's group of loads on the main agent's station and one workflow run of two agents, so both open details."""
    station = next(s for s in view["stations"] if s["node"] == "main")
    files = [("CLAUDE.md", 2500), ("~/.claude/CLAUDE.md", 1640)]
    station["groups"] = [
        {
            "id": "main@CLAUDE.md@2001.0",
            "segment": 0,
            "hook": "hook:PreToolUse:Edit",
            "first": 2001.0,
            "last": 2002.0,
            "count": 2,
            "tokens_est": sum(t for _, t in files),
            "files": [
                {"source": src, "first": 2001.0 + i, "count": 1, "tokens_est": t} for i, (src, t) in enumerate(files)
            ],
        }
    ]
    view["workflows"] = [
        {
            "run_id": "wf_dense01",
            "name": "dense-check",
            "status": "completed",
            "status_text": "completed",
            "agent_count": 2,
            "total_tokens": 4200,
            "start": 2400.0,
            "duration_ms": 90000,
            "segment": 0,
            "refusal": None,
            "phases": [{"title": "Build", "agents": ["a2"]}, {"title": "Verify", "agents": ["a3"]}],
            "unphased": [],
        }
    ]


@given(DENSE)
def step_dense_view(context):
    view = json.loads(PANELS_VIEW.read_text(encoding="utf-8"))
    for edit in (_long_name, _earlier_basis, _eight_tracks):
        edit(view)
    _eight_more_files(view, 5.0, 6.0, 0)
    _hook_group_and_workflow(view)
    context.view_overrides = {**getattr(context, "view_overrides", {}), **view}


def _floor(context, width: int) -> dict | None:
    cache = context.__dict__.setdefault("_floor_seen", {})
    if width in cache:
        return cache[width]
    node, chrome = shutil.which("node"), shutil.which("google-chrome") or shutil.which("chromium")
    if node is None or chrome is None:
        context.scenario.skip("SKIPPED LOUDLY: no node or Chrome on PATH, the page was not driven")
        return None
    done = subprocess.run(
        [node, str(SCRIPT), context.url, str(width)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
        check=False,
        env={**os.environ, "CHROME_BIN": chrome},
    )
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["ready"], f"the page did not draw the dense view at {width} px"
    cache[width] = seen
    return seen


def _opened(seen: dict) -> dict[str, dict]:
    states = seen["states"]
    openers = {name: state for name, state in states.items() if "found" in state}
    assert openers, list(states)
    assert all(s["found"] and s["shown"] for s in openers.values()), (
        seen["width"],
        "a details kind did not open",
        openers,
    )
    kinds = {s["kind"] for s in openers.values()}
    assert kinds == _registered_kinds(), (seen["width"], "opened kinds differ from the registered ones", sorted(kinds))
    return openers


def _states(seen: dict) -> dict[str, dict]:
    _opened(seen)
    return {name: state["measured"] for name, state in seen["states"].items()}


def _each_width(context) -> list[dict] | None:
    runs = [_floor(context, width) for width in WIDTHS]
    return None if None in runs else runs


@then("at 1280 and at 1920 px no text is clipped without an ellipsis, on the page or in any kind of details")
def step_no_clipped_text(context):
    runs = _each_width(context)
    if runs is None:
        return
    assert runs
    for seen in runs:
        measures = list(_states(seen).items())
        assert measures
        for name, measured in measures:
            width = seen["width"]
            assert measured["boxes"] > 0, f"{width} px, {name}: no clipping box was found to check"
            assert not measured["clipped"], (width, name, "clipped without an ellipsis", measured["clipped"])
            assert not measured["clamped"], (width, name, "line clamp missing its clamp", measured["clamped"])


@then("at 1280 and at 1920 px the own context row keeps its name, with at least its first word in full")
def step_own_row_name(context):
    runs = _each_width(context)
    if runs is None:
        return
    assert runs
    for seen in runs:
        name = seen["ownName"]
        assert name["width"] > 0, (seen["width"], "own context row name has no room", name)
        assert name["keepsFirstWord"], (seen["width"], "name cut inside its first word", name)


@then("at 1280 and at 1920 px no word of the prose in any kind of details is broken across lines")
def step_no_broken_words(context):
    runs = _each_width(context)
    if runs is None:
        return
    assert runs
    for seen in runs:
        states = _states(seen)
        counts = {name: states[name]["words"] for name in _opened(seen)}
        figures = list(counts.values())
        assert figures
        assert all(figures), (seen["width"], "a details kind holds no prose to check", counts)
        measures = list(states.items())
        assert measures
        for name, measured in measures:
            assert not measured["broken"], (seen["width"], name, "word broken mid-word", measured["broken"])


@then("at 1280 and at 1920 px no card overlaps another card, a tool track or a label")
def step_no_overlap(context):
    runs = _each_width(context)
    if runs is None:
        return
    assert runs
    for seen in runs:
        canvas = seen["canvas"]
        assert canvas["cards"] > 0 and canvas["others"] > 0, canvas
        assert canvas["snodeColumns"] >= 2, f"{seen['width']} px: the view must fill both source columns: {canvas}"
        assert canvas["tracks"] >= 3, f"{seen['width']} px: the view must track three tools or more: {canvas}"
        assert not canvas["overlaps"], (seen["width"], canvas["overlaps"])
