"""Step definitions for the x-ray page fixes: wording, counts, scope buttons, hint bar, late results and view fields."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from behave import given, then  # type: ignore[import-untyped]

SCRIPT = Path(__file__).resolve().parents[1] / "xray_fix.mjs"
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "xray"
UNRECORDED = "not recorded in this session"


def _drive(context, mode: str, args: dict | None = None) -> dict | None:
    node, chrome = shutil.which("node"), shutil.which("google-chrome") or shutil.which("chromium")
    if node is None or chrome is None:
        context.scenario.skip("SKIPPED LOUDLY: no node or Chrome on PATH, the page was not driven")
        return None
    done = subprocess.run(
        [node, str(SCRIPT), context.url, mode, json.dumps(args or {})],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
        env={**os.environ, "CHROME_BIN": chrome},
    )
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["ready"], f"the page did not draw the fixture in mode {mode}"
    return seen


def _node(view: dict, node_id: str) -> dict:
    return next(n for n in view["nodes"] if n["id"] == node_id)


def _kind_flag(view: dict, kind: str, flag: str, value: bool) -> None:
    next(k for k in view["adapter"]["source_kinds"] if k["key"] == kind)[flag] = value


def _unrecorded_memory(view: dict) -> None:
    for s in view["sources"]:
        if s["kind"] == "memory":
            s.update(availability="unrecorded", had_by=[], cost_usd_est=None)
    row = next(f for f in view["funnel"] if f["kind"] == "memory")
    row.update(loaded=None, used=None)
    detail = _node(view, "a1")["detail"]
    detail.update(back_tokens_est=None, back_ratio=None)


def _instructions_are_memory(view: dict) -> None:
    for k in view["adapter"]["source_kinds"]:
        k["instructions"] = k["key"] == "memory"


def _memory_on_the_spine(view: dict) -> None:
    _kind_flag(view, "hook", "spine", False)
    _kind_flag(view, "memory", "spine", True)


def _late_load(view: dict) -> None:
    station = next(s for s in view["stations"] if s["node"] == "a1")
    next(ld for ld in station["loads"] if ld["source"] == "CLAUDE.md")["t"] = 150.0


def _over(view: dict) -> None:
    comp = _node(view, "main")["detail"]["composition"]
    # A reply row ends with its over-estimate flag, then whether it was measured.
    comp["replies"][comp["peak"]][-2] = True


def _no_replies(view: dict) -> None:
    _node(view, "a1")["detail"]["peak"] = None


def _line_break_id(view: dict) -> None:
    changed = json.loads(json.dumps(view).replace(".claude/rules/rules-engine.md", ".claude/rules/rules-\\nengine.md"))
    view.clear()
    view.update(changed)


def _fourteen_tools(view: dict) -> None:
    names = [f"Tool{i:02d}" for i in range(14)]
    n = 0
    for track in view["track"]:
        for call in track["calls"]:
            call["tool"] = names[n % 14 if n % 3 else n % 5]
            n += 1


def _short_run(view: dict) -> None:
    node = _node(view, "a4")
    node["end"] = node["start"] + 4.0
    edge = next(e for e in view["edges"] if e["to"] == "a4")
    edge["out_t"], edge["back_t"] = node["start"] - 1.5, node["end"]


def _idle_start(view: dict) -> None:
    main = next(t for t in view["track"] if t["node"] == "main")
    main["calls"] = [c for c in main["calls"] if c["t"] >= 60.0]
    main["breaks"] = [{"start": 0.0, "end": 60.0}, {"start": 1250.0, "end": 1500.0}, *main["breaks"]]


def _eight_tracks(view: dict) -> None:
    categories = view["adapter"]["categories"]
    for category in categories:
        category["track"] = True
    template = categories[0]
    categories.extend({**template, "key": key, "label": key.title()} for key in ("fetch", "search"))


def _eight_more_files(view: dict, first: float, step: float, segment: int) -> None:
    """Eight more rule files the main agent loads from `first` on, `step` s apart, so both source columns hold cards."""
    template = next(s for s in view["sources"] if s["id"] == ".claude/rules/style.md")
    station = next(s for s in view["stations"] if s["node"] == "main")
    for i in range(8):
        path = f".claude/rules/extra-{i}.md"
        names = {"id": path, "name": path, "path": path, "label": path, "availability": "loaded", "had_by": ["main"]}
        view["sources"].append({**template, **names})
        load = {"tokens_est": 700, "trigger": "path_match", "event": None, "small": False}
        station["loads"].append({**load, "source": path, "t": first + step * i, "segment": segment})


def _many_early_files(view: dict) -> None:
    _eight_more_files(view, 5.0, 6.0, 0)


def _idle_stretch_many_files(view: dict) -> None:
    # The fixture's long idle stretch, 4500 s to 6900 s, is where the files load; the first minute is idle too.
    _idle_start(view)
    _eight_more_files(view, 4600.0, 250.0, 1)


def _break_across_full_row(view: dict) -> None:
    # The main agent is idle from 100 s to 300 s, where five subagents launch and eight more files load, so the stripe's
    # rows hold a card in every column and its label has no free slot.
    main = next(t for t in view["track"] if t["node"] == "main")
    main["calls"] = [c for c in main["calls"] if not 100.0 <= c["t"] <= 300.0]
    main["breaks"] = [{"start": 100.0, "end": 300.0}, *main["breaks"]]
    _eight_more_files(view, 110.0, 20.0, 0)


def _second_failure(view: dict, count: int) -> None:
    main = next(t for t in view["track"] if t["node"] == "main")
    main["failure_runs"].append({"first": 1302.0, "last": 1398.0, "count": count, "call_id": "toolu_fail0"})


def _overlapping_failures_same_text(view: dict) -> None:
    _second_failure(view, next(t for t in view["track"] if t["node"] == "main")["failure_runs"][0]["count"])


def _overlapping_failures_other_text(view: dict) -> None:
    _second_failure(view, 12)


def _hook_load_and_stretch(view: dict) -> None:
    main = next(s for s in view["stations"] if s["node"] == "main")
    main["loads"] = [
        ld for ld in main["loads"] if ld["source"] not in ("hook:PreToolUse:Edit", "hook:PostToolUse:Edit")
    ]
    main["hooks"] = [{**main["hooks"][0], "first": 5006.0, "last": 5010.0, "count": 3, "segment": 1}]


CHANGES = {
    "a hook stretch and a hook load sit within the merge gap": _hook_load_and_stretch,
    "the main agent was idle for its first minute": _idle_start,
    "the adapter tracks eight tool categories": _eight_tracks,
    "the main agent idled while subagents launched and eight more files loaded": _break_across_full_row,
    "a second failed run overlaps the first with the same command and count": _overlapping_failures_same_text,
    "a second failed run overlaps the first with the same command and another count": _overlapping_failures_other_text,
    "the main agent idled at the start and loaded eight more files in its long idle stretch": _idle_stretch_many_files,
    "the main agent loaded eight more files in its first minute": _many_early_files,
    "the reviewer subagent ran for only four seconds": _short_run,
    "its calls used fourteen tools": _fourteen_tools,
    "the first subagent has no replies": _no_replies,
    "a source id holds a line break": _line_break_id,
    "its memory was not recorded": _unrecorded_memory,
    "only memory files count as instructions": _instructions_are_memory,
    "memory loads stay on the spine and hook loads do not": _memory_on_the_spine,
    "the first subagent loaded CLAUDE.md late": _late_load,
    "the main agent's estimates overshoot": _over,
}


@given('the bundled page is served over the "{name}" fixture view changed so {change}')
def step_serve_changed(context, name, change):
    view = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    CHANGES[change](view)
    path = Path(tempfile.gettempdir()) / f"xray_fix_{os.getpid()}_{abs(hash(change))}.json"
    path.write_text(json.dumps(view), encoding="utf-8")
    context.add_cleanup(lambda: path.unlink(missing_ok=True))
    context.execute_steps(f'Given the bundled page is served over the "{str(path)[:-5]}" fixture view')


@given("the server refuses the call route")
def step_call_refused(context):
    context.call_refused = True


@given("the server has not recorded the call's result yet")
def step_no_result(context):
    context.call_result = False


@then(
    "the Sources table prints each count of findings, a dash for none, "
    'and "not visible" for a built-in item the transcript hides'
)
def step_findings_column(context):
    seen = _drive(context, "sources_table")
    if seen is None:
        return
    view = context.fixture
    assert "[object Object]" not in seen["all"], seen["all"]
    rows = {r["id"]: r for r in seen["rows"]}
    counts = {s["id"]: (s["findings"] or {}).get("count", 0) for s in view["sources"]}
    assert any(counts.values()) and not all(counts.values())
    for source_id, count in counts.items():
        row = rows[source_id]
        assert row["finds"] == (str(count) if count else "\u2013"), (source_id, row)
        assert ("tb-find" in row["findsClass"]) == bool(count), (source_id, row)
    assert not any(key.startswith("builtin:") for key in rows), list(rows)


@then("the Sources table says the memory files were not recorded in this session, not that they were never loaded")
def step_unrecorded_table(context):
    seen = _drive(context, "unrecorded")
    if seen is None:
        return
    assert seen["header"] == {"used": "\u2013", "total": "/56", "title": seen["header"]["title"]}, seen["header"]
    assert UNRECORDED in seen["header"]["title"], seen["header"]
    assert seen["rows"] and all(r.startswith(UNRECORDED) for r in seen["rows"]), seen["rows"]
    assert seen["table"] and all(r == UNRECORDED for r in seen["table"]), seen["table"]
    assert UNRECORDED in seen["peek"] and "never loaded" not in seen["peek"], seen["peek"]


@then("the subagent's Output line says its hand-back size is not known and shows no ratio")
def step_unknown_back(context):
    seen = _drive(context, "unrecorded")
    if seen is None:
        return
    assert "not known" in seen["output"] and "smaller" not in seen["output"], seen["output"]


@then("a call's details list the files of the kinds the view flags as instructions")
def step_call_instructions(context):
    view = context.fixture
    flagged = {k["key"] for k in view["adapter"]["source_kinds"] if k.get("instructions")}
    by_id = {s["id"]: s for s in view["sources"]}
    calls = sorted(((c["t"], t["node"], c) for t in view["track"] for c in t["calls"]), key=lambda r: r[0])[:150]
    held = {
        n["id"]: [
            r["source"]
            for r in n["detail"]["in_context"]["rows"]
            if r["key"] == "source" and by_id[r["source"]]["kind"] in flagged
        ]
        for n in view["nodes"]
        if n["detail"].get("in_context")
    }
    index = max(i for i, r in enumerate(calls) if held.get(r[1]))
    _, node_id, call = calls[index]
    want = held[node_id]
    seen = _drive(context, "calls_instr", {"id": call["use_id"], "index": index})
    if seen is None:
        return
    assert want, "the chosen call has no flagged file in context"
    assert seen["sources"] == want, (seen["sources"], want)
    counts = [(by_id[w]["findings"] or {}).get("count", 0) for w in want]
    assert seen["finds"] == [f"{n} findings" if n else "" for n in counts], seen["finds"]


@then(
    "the Graph tab shows the agent summary, the Tool calls and Sources tabs show none, no scope buttons "
    "and a hint bar only on the Graph tab"
)
def step_solo(context):
    seen = _drive(context, "solo")
    if seen is None:
        return
    node = context.fixture["nodes"][0]
    assert seen["tab"] == "graph", seen
    assert seen["scopeButtons"] == 0, "a session with one agent shows scope buttons"
    assert seen["hintHidden"] is True and seen["hintSources"] is True and seen["hintGraph"] is False, seen
    labels = ["Peak context", "Est. cost"]
    # The summary is the Graph tab's right column; the table tabs have no right pane while nothing is open.
    assert seen["tilesCalls"] == [] and seen["tilesSources"] == [], seen
    assert seen["sideCalls"] is True and seen["sideSources"] is True, seen
    tiles = seen["tiles"]
    assert [t[: len(x)] for t, x in zip(tiles, labels, strict=True)] == labels, tiles
    assert not any("this agent" in t for t in tiles), "one agent is not 'this agent'"
    assert seen["context"] and seen["context"].endswith("latest reply"), seen
    assert f"${node['detail']['cost']['total_usd']:.2f}" in seen["tiles"][1], seen["tiles"]


@then("the scope button of a long agent name is cut with an ellipsis and carries the full name")
def step_scope_name(context):
    seen = _drive(context, "scope_name", {"chain": ["main", "a2"]})
    if seen is None:
        return
    name = _node(context.fixture, "a2")["name"]
    button = seen["button"]
    assert button["title"] == f"{name} only", button
    assert button["truncated"] is True and button["width"] < 320, button


@then('"Show all" closes when a filter changes')
def step_show_all(context):
    seen = _drive(context, "show_all")
    if seen is None:
        return
    assert seen["start"].startswith("Show all"), seen
    assert seen["opened"].startswith("Show first"), seen
    assert seen.get("afterFilter", "").startswith("Show all"), seen


@then("a call opened before its result landed shows the result after the view changes")
def step_late_result(context):
    seen = _drive(context, "late_result")
    if seen is None:
        return
    assert "No result recorded" in seen["before"], seen["before"]
    assert "result of toolu_" in seen["after"], seen["after"]


@then("the page opens on the Graph tab and the session picked in the header opens on it too")
def step_default_tab(context):
    seen = _drive(context, "default_tab")
    if seen is None:
        return
    assert seen["first"] == "graph", seen
    assert seen["picked"] == "?session=sess-bbb", seen
    assert seen["later"] == "graph", seen


@then("the main agent's cost tile and details list the session total, the subagents' share and the costliest subagents")
def step_cost(context):
    seen = _drive(context, "cost")
    if seen is None:
        return
    cost = context.fixture["session_cost"]
    main = next(usd for node_id, usd in cost["by_agent"] if node_id == "main")
    assert "Est. cost · this agent" in seen["tile"] and f"Session ~${cost['total_usd']:.2f}" in seen["tile"], seen[
        "tile"
    ]
    assert f"~${cost['total_usd'] - main:.2f}" in seen["tile"], seen["tile"]
    assert "Session" in seen["panel"] and f"~${cost['total_usd']:.2f}" in seen["panel"], seen["panel"]
    want = [(node_id, usd) for node_id, usd in cost["by_agent"] if node_id != "main"][:5]
    assert [r["id"] for r in seen["list"]] == [w[0] for w in want], seen["list"]
    for row, (_, usd) in zip(seen["list"], want, strict=True):
        assert row["text"].endswith(f"~${usd:.2f}"), row


@then("the details word the cache figures, the work size, the load time and the exact total as the numbers mean")
def step_wording(context):
    seen = _drive(context, "wording")
    if seen is None:
        return
    view = context.fixture
    assert seen["total"].endswith(" · latest reply") and not seen["total"].startswith("~"), seen["total"]
    assert "Read from cache at this turn" in seen["peak"], seen["peak"]
    assert "Read from cache across all replies" in seen["cost"], seen["cost"]
    assert seen["roles"] == ["Index", "Read on demand"], seen["roles"]
    late = next(r for r in seen["loadedIn"] if r["id"] == "a1")
    assert late["text"].endswith("2:30"), late
    detail = _node(view, "a1")["detail"]
    work = (detail["peak"] - detail["context_start"] + 500) // 1000
    assert f"{work}k of work" in seen["output"], seen["output"]
    assert "Result after" in seen["head"] and "Took" not in seen["head"], seen["head"]
    assert "Result after" in seen["kv"] and "Took" not in seen["kv"], seen["kv"]
    assert seen["k1"] == ["10M", "1M", "1.5M", "10k", "1.23M"], seen["k1"]


@then("the peak details say the estimates overshoot and no percentage passes 100")
def step_over(context):
    seen = _drive(context, "over")
    if seen is None:
        return
    assert "add up to more than the exact total" in seen["peak"], seen["peak"]
    assert seen["pcts"] and all(int(p.rstrip("%")) <= 100 for p in seen["pcts"]), seen["pcts"]


@then("only the memory loads and the hook firings are stations on the spine")
def step_spine_flag(context):
    seen = _drive(context, "canvas")
    if seen is None:
        return
    view = context.fixture
    memory = {s["id"] for s in view["sources"] if s["kind"] == "memory"}
    assert memory & set(seen["stations"]), seen["stations"]
    hooks = {s["id"] for s in view["sources"] if s["kind"] == "hook"}
    firings = {h["source"] for st in view["stations"] for h in st.get("hooks", [])}
    assert (set(seen["stations"]) & hooks) <= firings, seen["stations"]


@then("the link to Tool calls opens it for the agent on screen only")
def step_calls_link(context):
    seen = _drive(context, "canvas")
    if seen is None:
        return
    view = context.fixture
    assert seen["link"] == {"tab": "calls", "scope": "one"}, seen["link"]
    assert seen["tab"] == "calls" and seen["scopeOne"] == "true", seen
    mine = len(next(t for t in view["track"] if t["node"] == "main")["calls"])
    total = sum(len(t["calls"]) for t in view["track"])
    assert seen["summary"].startswith(f"{mine} of {total} calls"), seen["summary"]


@then("the subagent's Output line says the size of its work is not known and never reads 0 of work")
def step_no_peak(context):
    seen = _drive(context, "unrecorded")
    if seen is None:
        return
    assert "0 of work" not in seen["output"] and "work is not known" in seen["output"], seen["output"]


@then("the merged pill names one hook load and three firings and no pill says station")
def step_merged_names_what_it_holds(context):
    from steps.xray_steps import _page

    seen = _page(context, "p4stations")
    if seen is None:
        return
    merged = [s for s in seen["stations"] if s["kind"] == "merged"]
    assert len(merged) == 1 and merged[0]["text"] == "1 hook load \u00b7 3 firings", seen["stations"]
    assert merged[0]["label"].startswith("1 hook load \u00b7 3 firings: "), merged[0]
    assert not [s for s in seen["stations"] if "station" in s["text"].lower()], seen["stations"]


@then("every file card keeps its size and time line inside the card")
def step_snode_line_inside(context):
    from steps.xray_steps import _page

    seen = _page(context, "snodes")
    if seen is None:
        return
    assert seen["snodes"], "the page drew no file card"
    assert any("\u2193 ~" in (n["text"] or "") and " \u00b7 " in n["text"] for n in seen["snodes"]), seen["snodes"]
    outside = [n for n in seen["snodes"] if n["ss"] > n["card"] + 0.5]
    assert not outside, outside


@then("at 1280 px the graph is at its smallest zoom and scrolls sideways only inside its own box")
def step_fit_any_tracks(context):
    from steps.xray_steps import _page

    seen = _page(context, "widthfit", 1280)
    if seen is None:
        return
    fit = seen["fit"]
    assert fit["canvas"] > 840, f"the canvas is not wider for the extra tracks: {fit}"
    assert float(fit["zoom"]) == 0.72, f"the graph is not at its smallest zoom: {fit}"
    assert fit["page"] <= 0 and fit["graph"] > 0, fit


@then("at 1101 px the graph is at its smallest zoom, has no vertical scrollbar and the page does not scroll sideways")
def step_fit_without_scrollbar(context):
    from steps.xray_steps import _page

    seen = _page(context, "widthfit", 1101)
    if seen is None:
        return
    fit = seen["fit"]
    assert fit["canvas"] > 840, f"the canvas is not wider for the extra tracks: {fit}"
    assert float(fit["zoom"]) == 0.72, f"the graph is not at its smallest zoom: {fit}"
    assert fit["page"] <= 0 and fit["bars"][0] == 0, fit


@then("every rail marker and station dot still measures at least 24 pixels each way with the graph zoomed out")
def step_hit_areas_zoomed(context):
    from steps.xray_a11y_steps import MIN_TARGET, _a11y

    seen = _a11y(context, "hit-areas", 1280)
    if seen is None:
        return
    assert seen["zoom"] < 1, f"the graph is not zoomed out, so this guards nothing: {seen['zoom']}"
    assert any("station" in t["cls"] for t in seen["targets"]), "the fixture draws no station dot to measure"
    small = [t for t in seen["targets"] if t["w"] < MIN_TARGET - 0.01 or t["h"] < MIN_TARGET - 0.01]
    assert not small, small


@then("no label is cut mid-text, drawn over a card, or showing text that is not its own")
def step_labels_whole_or_short(context):
    from steps.xray_canvas_steps import _canvas

    seen = _canvas(context, "breaks")
    if seen is None:
        return
    labels = [*seen["labels"], *seen["failures"]]
    assert seen["labels"] and seen["failures"] and labels, seen
    for label in labels:
        assert not label["clipped"], ("a label is cut to fewer characters than its short form", label)
        assert label["text"] in (label["full"], label["short"], ""), ("a label shows a form that is not its own", label)
        assert not label["hits"], ("a label is drawn over a card", label)


FORMS = {"its whole text": "full", "only its short form": "short", "no text": None}


@then('at {width:d} pixels the label "{full}" shows {form}')
def step_label_form(context, width, full, form):
    from steps.xray_canvas_steps import _canvas

    seen = _canvas(context, "breaks", width=width)
    if seen is None:
        return
    matches = [label for label in [*seen["labels"], *seen["failures"]] if label["full"] == full]
    assert len(matches) == 1, (full, matches)
    label = matches[0]
    shown = label[FORMS[form]] if FORMS[form] else ""
    assert label["short"] and label["short"] != full, ("the label has no distinct short form", label)
    assert label["text"] == shown, (form, label)
    assert not label["clipped"] and not label["hits"], label
    whole = form == "its whole text"
    assert label["reachTitle"] == ("" if whole else full), ("the full text is not what the pointer reaches", label)
    assert whole or label["reachEvents"] != "none", ("the full text cannot be reached by the pointer", label)
    assert whole or label["reachName"] == full, ("the full text is not the accessible name", label)


@then("the failure labels show text without overlapping each other or a card")
def step_failure_labels_apart(context):
    from steps.xray_canvas_steps import _canvas

    seen = _canvas(context, "breaks")
    if seen is None:
        return
    failures = seen["failures"]
    assert len(failures) == 2, failures
    for label in failures:
        assert label["text"] in (label["full"], label["short"]), ("a failure label shows another form", label)
        assert label["text"], ("a failure label shows no text", label)
        assert not label["hits"], ("a failure label is drawn over a card or another label", label)
    first, second = failures
    apart = first["right"] <= second["left"] + 0.5 or second["right"] <= first["left"] + 0.5
    assert apart or first["bottom"] <= second["top"] or second["bottom"] <= first["top"], (first, second)


@then("no file card overlaps the side track, its labels or the failure runs")
def step_snodes_clear_of_track(context):
    from steps.xray_steps import _page

    seen = _page(context, "snodetracks")
    if seen is None:
        return
    columns = {round(n["left"]) for n in seen["snodes"]}
    assert len(columns) >= 2, f"the fixture must fill both source columns, cards sit at {sorted(columns)}"
    tracked = [c for c in context.fixture["adapter"]["categories"] if c["track"]]
    labels = [t for t in seen["tracks"] if "tlabel" in t["what"]]
    assert len(tracked) >= 3 and len(labels) == len(tracked), (len(tracked), seen["tracks"])
    hits = [
        (n["id"], t["what"])
        for n in seen["snodes"]
        for t in seen["tracks"]
        if n["left"] < t["right"] and n["right"] > t["left"] and n["top"] < t["bottom"] and n["bottom"] > t["top"]
    ]
    assert not hits, hits
