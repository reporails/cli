"""Step definitions for the Sources panel, the right column and the details contents of the x-ray page."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from behave import given, then  # type: ignore[import-untyped]

from reporails_cli.core.discovery.agent_discovery import claude_project_folder_name

SCRIPT = Path(__file__).resolve().parents[1] / "xray_panels.mjs"


def _panels(context, mode: str, *grown: str) -> dict | None:
    node, chrome = shutil.which("node"), shutil.which("google-chrome") or shutil.which("chromium")
    if node is None or chrome is None:
        context.scenario.skip("SKIPPED LOUDLY: no node or Chrome on PATH, the page was not driven")
        return None
    done = subprocess.run(
        [node, str(SCRIPT), context.url, mode, *grown],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
        env={**os.environ, "CHROME_BIN": chrome},
    )
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["ready"], f"the page did not draw the fixture in mode {mode}"
    return seen


def _tokens(text: str) -> float:
    number = re.search(r"([\d.]+)([kM]?)", text)
    assert number, text
    return float(number.group(1)) * {"": 1, "k": 1e3, "M": 1e6}[number.group(2)]


def _kept(groups: list[dict]) -> list[tuple]:
    return [(g["kind"], g["used"], g["total"], g["rows"], g["more"]) for g in groups]


@then("turning an eye off changes only the graph, never the Sources groups or their item counts")
def step_eye(context):
    seen = _panels(context, "eye")
    if seen is None:
        return
    assert _kept(seen["before"]) == _kept(seen["after"]), (seen["before"], seen["after"])
    agents = next(g for g in seen["after"] if g["kind"] == "agent")
    assert agents["off"] == "subagents hidden on the graph", agents
    assert agents["eye"] == "Show subagents on the graph", agents
    assert seen["after"][0]["kind"] == context.fixture["adapter"]["source_kinds"][0]["key"], seen["after"]


@then("headers carry one used of total figure and a findings line only with findings, and rows say their facts")
def step_headers(context):
    seen = _panels(context, "rows")
    if seen is None:
        return
    view = context.fixture
    by_kind = {g["kind"]: g for g in seen["groups"]}
    assert list(by_kind) == [k["key"] for k in view["adapter"]["source_kinds"]], list(by_kind)
    for key, group in by_kind.items():
        assert group["dots"] == 0, f"{key} header carries a status dot"
    rules = by_kind["rule"]
    assert (rules["used"], rules["total"], rules["title"]) == ("1", "/2", "1 of 2 loaded"), rules
    assert by_kind["instructions"]["finds"] == "21 findings", by_kind["instructions"]
    assert by_kind["skill"]["finds"] is None and by_kind["skill"]["off"] is None, by_kind["skill"]
    rows = {r["id"]: r for r in seen["rows"]}
    assert re.fullmatch(r"~2\.5k tok · ~\$0\.01 · 21 findings", rows["CLAUDE.md"]["line2"]), rows["CLAUDE.md"]
    assert rows["packages/cli/CLAUDE.md"]["line2"] == "not loaded", rows["packages/cli/CLAUDE.md"]
    assert rows[".claude/rules/rules-engine.md"]["scoped"], rows[".claude/rules/rules-engine.md"]
    assert rows["builtin-agent:Explore"]["line2"] == "built in · launched as 1 subagent", rows["builtin-agent:Explore"]
    assert not any(key.startswith("builtin:") for key in rows), list(rows)


@then("the right column shows the main agent, then a selected subagent, and the context rows add up")
def step_column(context):
    seen = _panels(context, "column")
    if seen is None:
        return
    view = context.fixture
    nodes = {n["id"]: n for n in view["nodes"]}
    assert seen["main"]["kicker"] == "Viewing · main agent" and seen["main"]["back"] is None, seen["main"]
    assert seen["main"]["output"] is None and not seen["main"]["drill"], seen["main"]
    assert seen["main"]["chips"] == len(view["adapter"]["source_kinds"]), seen["main"]
    sub = seen["sub"]
    assert sub["kicker"] == "Selected · depth 1" and sub["back"] == "← main agent", sub
    assert sub["output"] and sub["output"].startswith("Output") and "Returned to main agent" in sub["output"], sub
    assert "came back" not in sub["output"] and sub["drill"], sub
    assert any(text.startswith("Parent had but didn't pass on:") for text in sub["withheld"]), sub["withheld"]
    assert seen["again"]["kicker"] == "Viewing · main agent" and seen["again"]["back"] is None, seen["again"]
    for shown, node_id in ((seen["main"], "main"), (sub, "a4")):
        node = nodes[node_id]
        ic = node["detail"]["in_context"]
        assert len(shown["rows"]) == len(ic["rows"]) + 1, shown["rows"]
        assert not ic["over"]
        total = sum(_tokens(r["size"]) for r in shown["rows"])
        assert abs(total - ic["total"]) <= 0.02 * ic["total"], (total, ic["total"])
        assert shown["tools"] == [{"tool": t["tool"], "n": t["calls"]} for t in node["tools"]], shown["tools"]


@then("a selected subagent's down pill opens its task prompt and its up pill opens what it handed back")
def step_handoff(context):
    seen = _panels(context, "handoff")
    if seen is None:
        return
    assert seen["down"]["text"] == "task text of a4" and seen["down"]["kicker"].startswith("Task prompt"), seen["down"]
    assert seen["up"]["text"] == "handed-back text of a4", seen["up"]
    assert seen["up"]["kicker"].startswith("Hand-back message"), seen["up"]
    assert seen["down"]["tag"] == seen["up"]["tag"] == "BUTTON", seen


@then("a selected short subagent's down and up pills do not overlap and each opens its text")
def step_short_pills(context):
    seen = _panels(context, "short_pills")
    if seen is None:
        return
    d, u = seen["down"]["rect"], seen["up"]["rect"]
    apart = d["right"] <= u["left"] or u["right"] <= d["left"] or d["bottom"] <= u["top"] or u["bottom"] <= d["top"]
    assert apart, seen
    assert seen["down"]["top"] == "down" and seen["up"]["top"] == "up", seen
    assert seen["down"]["kicker"].startswith("Task prompt"), seen["down"]
    assert seen["up"]["kicker"].startswith("Hand-back message"), seen["up"]


@then("a failed subagent's Failed line opens the text its parent received")
def step_failed_handback(context):
    seen = _panels(context, "failed_handback")
    if seen is None:
        return
    assert seen["failed"]["line"] == "Failed", seen["failed"]
    assert seen["failed"]["kicker"].startswith("Result the parent received"), seen["failed"]
    assert seen["failed"]["text"] == "handed-back text of a9", seen["failed"]
    assert seen["pill"]["kicker"].startswith("Result the parent received"), seen["pill"]
    assert "What the parent received" in seen["pill"]["title"], seen["pill"]
    assert seen["pill"]["text"] == "handed-back text of a9", seen["pill"]


@then("a source opens its text from the file route and the peak legend adds up to the whole")
def step_details(context):
    seen = _panels(context, "details")
    if seen is None:
        return
    assert seen["source"]["title"] == "CLAUDE.md" and seen["source"]["text"] == "text of CLAUDE.md", seen["source"]
    assert "Loaded by" in seen["source"]["body"] and "21 findings" in seen["source"]["body"], seen["source"]["body"]
    assert "Est. cost" in seen["source"]["body"] and "Method" in seen["source"]["body"]
    total = sum(int(p.rstrip("%")) for p in seen["peak"]["pcts"])
    assert 97 <= total <= 103, seen["peak"]
    comp = next(n for n in context.fixture["nodes"] if n["id"] == "main")["detail"]["composition"]
    assert seen["peak"]["title"] == f"{comp['replies'][comp['peak']][1]:,} tokens", seen["peak"]
    assert "Most expensive turn" in seen["cost"] and "list price" in seen["cost"], seen["cost"]


@then("the session cost details count the replies that could not be priced as replies")
def step_unpriced(context):
    seen = _panels(context, "unpriced")
    if seen is None:
        return
    n = context.fixture["session_cost"]["unpriced"]
    assert n > 0 and f"{n} replies not priced" in seen["cost"], seen["cost"]


@then("hovering a Sources row of a kind whose eye is off still highlights that row")
def step_eye_hover(context):
    seen = _panels(context, "eye_hover")
    if seen is None:
        return
    assert seen["eyePressed"] == "false", seen
    assert seen["hovered"] is True, seen


@then("hovering spine items and groups changes nothing, and clicking a spine item opens its details")
def step_hover_calm(context):
    _hover_calm(_panels(context, "hover_calm"))


def _hover_calm(seen: dict | None) -> None:
    if seen is None:
        return
    assert seen["hovered"] > 0, seen
    assert seen["columnAfter"] == seen["columnBefore"], (seen["columnBefore"], seen["columnAfter"])
    assert seen["openAfter"] == seen["openBefore"], (seen["openBefore"], seen["openAfter"])
    assert seen["station"] and seen["dialog"] and seen["title"], seen


@then("a source pinned on the graph stays pinned after the view changes and until it is cleared")
def step_pin(context):
    _pinned(_panels(context, "pin"))


def _pinned(seen: dict | None) -> None:
    if seen is None:
        return
    assert seen["pinnedByClick"] is False, seen
    assert seen["pinned"] and seen["clearAtOnce"] is True, seen
    assert seen["whileHovering"] == seen["pinned"], seen
    assert seen["afterUpdate"] == seen["pinned"] and seen["clearAfterUpdate"] is True, seen
    assert seen["clearAfterClear"] is False, seen


@then("every group's eye toggle lies within its title line, also with a second line under it")
def step_eye_line(context):
    seen = _panels(context, "eye_line")
    if seen is None:
        return
    rows = [*seen["rows"], seen["hiddenRow"]]
    assert seen["hiddenRow"]["subTop"] is not None, seen
    for r in rows:
        assert r["titleTop"] - 0.5 <= r["eyeTop"] and r["eyeBottom"] <= r["titleBottom"] + 0.5, r
        assert r["subTop"] is None or r["eyeBottom"] <= r["subTop"] + 0.5, r


def _dollars(text: str) -> list[float]:
    return [float(m) for m in re.findall(r"\$([\d.]+)", text.replace(",", ""))]


@then("a subagent's cost tile shows dollars and the main tile's session figure is the sum of the agents")
def step_sub_cost(context):
    session = _agent_costs(_panels(context, "sub_cost"))
    if session is not None:
        cost = context.fixture["session_cost"]
        assert abs(session - cost["total_usd"]) <= 0.011, (session, cost)


def _agent_costs(seen: dict | None) -> float | None:
    """Checks a subagent's tile shows dollars and the main tile's session line is its own cost plus the subagents';
    returns the session figure."""
    if seen is None:
        return None
    sub = _dollars(" ".join(seen["subTile"]))
    assert sub, seen["subTile"]
    main = _dollars(" ".join(seen["mainTile"]))
    assert len(main) >= 3, seen["mainTile"]
    own, session, subs = main[0], main[1], main[2]
    assert abs(session - (own + subs)) <= 0.011, seen["mainTile"]
    return session


def _grown(context) -> tuple[str, str]:
    """The session file of the real run and the reply row appended to it when the page should take a new view."""
    from steps.xray_steps import SESSION_ID, _reply, _usage  # behave puts features/ on sys.path

    folder = context.home / ".claude" / "projects" / claude_project_folder_name(context.project)
    reply = _reply(
        30, "2.1.309", context.project, "msg_late", [{"type": "text", "text": "one more"}], _usage(2000, 400), "r"
    )
    reply.pop("requestRef")
    assert reply["sessionId"] == SESSION_ID
    return str(folder / "session.jsonl"), json.dumps(reply)


@then("on the real page hovering changes nothing in the right column and a click on a spine source opens its details")
def step_real_hover(context):
    _hover_calm(_panels(context, "hover_calm"))


@then("on the real page a pin survives the session file growing and the page taking the new view")
def step_real_pin(context):
    seen = _panels(context, "pin", *_grown(context))
    _pinned(seen)
    if seen is not None:
        assert seen["versionAfter"] != seen["versionBefore"], f"the page never took a new view: {seen}"


@then("on the real page the subagent's cost tile shows dollars and the main tile's session line is main plus subagents")
def step_real_cost(context):
    assert _agent_costs(_panels(context, "sub_cost")) is not None or context.scenario.status == "skipped"


@then("the card and the row that opened the details are marked open and the one opened before is not")
def step_open_mark(context):
    seen = _panels(context, "open_mark")
    if seen is None:
        return
    card = seen["card"]
    assert card and seen["none"] == [], seen
    on_card = [m for m in seen["afterCard"] if m["source"] == card and m["tag"] == "BUTTON"]
    assert on_card and all(m["expanded"] == "true" for m in seen["afterCard"]), seen["afterCard"]
    assert seen["afterClose"] == [], seen["afterClose"]
    assert seen["afterRow"] and all(m["peek"] == "peak:main" and m["expanded"] == "true" for m in seen["afterRow"]), (
        seen["afterRow"]
    )


@then("an opened Sources row and an opened In context row keep the layout of the rows beside them")
def step_open_layout(context):
    seen = _panels(context, "open_layout")
    if seen is None:
        return
    assert len(seen["srKeys"]) == 2 and len(seen["icKeys"]) == 2, seen
    for opened, plain, sibling in (("srOpen", "srPlain", "srSibling"), ("icOpen", "icPlain", "icSibling")):
        assert seen[opened]["open"] and not seen[sibling]["open"], seen
        for prop in ("display", "marginTop", "textAlign"):
            assert seen[opened][prop] == seen[plain][prop] == seen[sibling][prop], (
                prop,
                seen[opened],
                seen[plain],
                seen[sibling],
            )
        assert seen[opened]["dot"] and seen[opened]["dot"] == seen[plain]["dot"], (seen[opened], seen[plain])


@then("a station pill, and a Tool calls row scrolled away and back, stay marked open and the Tool calls strip never is")
def step_open_more(context):
    seen = _panels(context, "open_more")
    if seen is None:
        return
    assert seen["stationKey"] and seen["station"] == {"expanded": "true", "on": True}, seen
    assert seen["row"] == {"expanded": "true", "on": True}, seen
    assert seen["away"] is None, ("the row must have left the page while scrolled away", seen)
    assert seen["back"] == {"expanded": "true", "on": True}, seen
    assert seen["strip"] == {"expanded": None, "open": False}, seen


# ---- text that does not fit its box: views derived from the panels fixture, so no fixture file is edited ----

PANELS_VIEW = Path(__file__).resolve().parents[2] / "fixtures" / "xray" / "view_panels.json"
LONG_NAME = "main agent of a long running session that carries a very long working name which cannot fit the header"
LONG_BASIS = "measured from an earlier request of the session, not the latest one"
LONG_PATH = "packages/" + "deeply-nested-directory-name-" * 6 + "CLAUDE.md"


def _derived(context, edit) -> None:
    view = json.loads(PANELS_VIEW.read_text(encoding="utf-8"))
    edit(view)
    context.view_overrides = {**getattr(context, "view_overrides", {}), **view}


def _long_name(view: dict) -> None:
    view["nodes"][0]["name"] = LONG_NAME


def _earlier_basis(view: dict) -> None:
    for node in view["nodes"]:
        node["detail"]["in_context"]["own"]["basis"] = "measured_earlier"
    for basis in view["adapter"]["context"]["basis"]:
        if basis["key"] == "measured_earlier":
            basis["label"] = LONG_BASIS


def _long_session_times(view: dict) -> None:
    """Time every in-context row like a session past a day (`25:22:48`) and give the own context a short basis label."""
    for node in view["nodes"]:
        context = node["detail"]["in_context"]
        for index, row in enumerate(context["rows"]):
            if row.get("t") is not None:
                row["t"] = 91368.0 + index
        context["own"]["basis"] = "measured"


def _long_path(view: dict) -> None:
    next(s for s in view["sources"] if s["id"] == "CLAUDE.md")["path"] = LONG_PATH


@given("the served view names its main agent with a name too long for the header")
def step_long_name(context):
    _derived(context, _long_name)


@given("the served view sizes the own context from an earlier request, with a long basis label")
def step_earlier_basis(context):
    _derived(context, _earlier_basis)


@given("the served view times its in-context rows like a session past a day, with a short own context basis label")
def step_long_session_times(context):
    _derived(context, _long_session_times)


@given("the served view gives CLAUDE.md a long path of no spaces")
def step_long_path(context):
    _derived(context, _long_path)


@then("the own context row at 1280 and 1920 px shows its whole name and its second line holds the long basis label")
def step_own_row_fits(context):
    seen = _panels(context, "own_row")
    if seen is None:
        return
    runs = list(seen["widths"].items())
    assert runs and [width for width, _ in runs] == ["1280", "1920"], runs
    for width, row in runs:
        name, detail, size = row["name"], row["detail"], row["size"]
        assert name and detail and size, (width, "the own context row drew no name, second line or size", row)
        assert not name["clipped"] and name["keepsFirstWord"], (width, "the name is cut off", name)
        assert LONG_BASIS in detail["text"] and "item" in detail["text"], (width, "no basis on line two", detail)
        assert not size["clipped"], (width, "the size is cut off", size)


@then("no in-context time and no short basis label is clipped at 1280 and 1920 px")
def step_no_clipped_times(context):
    seen = _panels(context, "row_clips")
    if seen is None:
        return
    runs = list(seen["widths"].items())
    assert runs, "the page drew no width"
    assert [width for width, _ in runs] == ["1280", "1920"], runs
    for width, cells in runs:
        times = [c for c in cells if c["kind"] == "time" and re.fullmatch(r"\d+:\d\d:\d\d", c["text"])]
        bases = [c for c in cells if c["kind"] == "basis"]
        assert times, (width, "no in-context time of a long session was drawn", cells)
        for cell in times:
            assert not cell["clipped"] and cell["width"] >= cell["whole"] - 0.5, (width, "a time is cut off", cell)
        assert bases, (width, "no own context basis label was drawn", cells)
        for cell in bases:
            assert not cell["clipped"] and cell["width"] >= cell["whole"] - 0.5, (width, "a basis is cut off", cell)
        name = seen["names"][width]
        assert name["keepsFirstWord"], (width, "the name is cut inside its first word", name)


@then("the header crumb of the long agent name at 1280 px ends in an ellipsis")
def step_crumb_ellipsis(context):
    seen = _panels(context, "crumb")
    if seen is None:
        return
    crumb = seen["crumb"]
    assert crumb["clipped"] and crumb["textOverflow"] == "ellipsis", ("the crumb is cut off without an ellipsis", crumb)
    assert crumb["right"] <= seen["crumbs"] + 0.5, ("the crumb runs past the header's crumbs", crumb, seen["crumbs"])


@then("no word of a details value is split across lines and the long path wraps inside the panel")
def step_values_wrap(context):
    seen = _panels(context, "kv_words")
    if seen is None:
        return
    values = seen["values"]
    prose = [v for v in values if v["words"] > 1]
    paths = [v for v in values if v["text"] == LONG_PATH]
    assert prose and len(paths) == 1, values
    for value in prose:
        assert not value["split"], ("a word is broken across lines", value)
    assert not paths[0]["over"] and not paths[0]["outside"], ("the long path leaves the panel", paths[0])
    assert not seen["dialog"]["over"] and not seen["dialog"]["body"], seen["dialog"]
