"""Step definitions for the named-file views property (`properties.feature`): one run's named files and its
finding count read the same in the stderr line, the text report and `--format json`.

The service stand-in scores every file of the request and reports a finding on one file only, so the run holds a
named file that is scored and has no finding. The clean file's own findings are the baseline run's: the rules it
trips offline are disabled for the scenario, so it stays clean whatever the rule set grows.
"""

from __future__ import annotations

import json
import re

from behave import given, then, when  # type: ignore[import-untyped]
from support import (
    STAND_IN_MESSAGE,
    STAND_IN_RULE,
    ServiceStandIn,
    fixture_project,
    handshake_body,
    rule_ids_in,
    run_ails,
    service_env,
    write_config,
)

from reporails_cli.formatters.text.display_constants import GROUP_LABELS

_FOLDER = "personas"
_BUSY, _CLEAN = f"{_FOLDER}/ivy.md", f"{_FOLDER}/quinn.md"
_NAMED = {_BUSY, _CLEAN}
_SETTINGS = ".claude/settings.json"
_COPILOT_MAIN = ".github/copilot-instructions.md"
# A baseline pass disables what the previous pass reported; a rule only a later pass reaches needs another pass.
_BASELINE_PASSES = 4
_SECTION_FOOTER = re.compile(r"^\s*└─ (?P<n>\d+) findings?\s*$", re.MULTILINE)
_GROUP = "|".join(re.escape(label) for label in GROUP_LABELS.values())
_SECTION_HEADER = re.compile(rf"^\s*┌─ (?P<group>{_GROUP}) \((?P<items>\d+)\)", re.MULTILINE)
# A Summary surface row: `<Group> (<items>):  <bar>  <score | not scored>`, then `  <k> findings` only when the
# group has findings; two rows may share a line.
_SUMMARY_ROW = re.compile(
    rf"(?P<group>{_GROUP}) \((?P<items>\d+)\):\s+[▓░]+\s+(?:not scored|\d+\.\d)(?:\s+(?P<k>[\d,]+) findings?)?"
)
_UNSCORED_ROW = re.compile(rf"(?P<group>{_GROUP}) \(\d+\):\s+░+\s+not scored")
_SUMMARY = "── Summary"
_FINDINGS_LINE = re.compile(
    r"^\s*Findings\s+(?P<total>[\d,]+) total"
    r"(?: · (?P<listed>[\d,]+) listed · (?P<conv>[\d,]+) documentation convention)?",
    re.MULTILINE,
)
# The plain words of the Pro heal footer and the unpaid pitch, as the text report prints them.
_CALL_TO_ACTION = ("Fix them:", "Pro adds the remedies")
_NAMED_LINE = re.compile(r"^(?P<n>\d+) named files are not loaded by", re.MULTILINE)
_CARD = re.compile(r"^\s*│ (?P<file>\S+\.md)\b", re.MULTILINE)


def _score_every_file(payload: dict, *, finding_on: str | None, unscored: str | None = None) -> tuple[int, object]:
    """A 200 diagnosis scoring each file the request carries, with one finding on `finding_on` only (or none).

    A file ending in `unscored` gets no score, as a real reply leaves a settings file.
    Each file reports atoms, as a real reply does, so the text Summary shows the scored groups' rows."""
    per_file = []
    for record in payload.get("files", []):
        path = record["path"]
        if unscored is not None and path.endswith(unscored):
            continue
        diagnostics = []
        if finding_on is not None and path.endswith(finding_on):
            diagnostics = [
                {
                    "file": path,
                    "line": 1,
                    "severity": "warning",
                    "rule": STAND_IN_RULE,
                    "message": STAND_IN_MESSAGE,
                    "fix": "Nothing to fix: the finding is the test service's.",
                }
            ]
        per_file.append({"file": path, "display_score": 6.3, "stats": {"atoms": 3}, "diagnostics": diagnostics})
    return 200, {"tier": "pro", "report": {"per_file": per_file, "quality": {"display_score": 6.3}}}


def _stand_in_project(context, fixture: str, finding_on: str | None, unscored: str | None = None) -> None:
    """Build the project from `fixture` and start the service stand-in that scores every file it is sent."""
    context.project = fixture_project(context.tmpdir, fixture)
    context.service = ServiceStandIn(
        (200, handshake_body("ok")),
        lambda payload: _score_every_file(payload, finding_on=finding_on, unscored=unscored),
    )
    context.run_env = service_env(context.service.url)
    context.add_cleanup(context.service.shutdown)
    context.add_cleanup(context.service.server_close)


def _baseline_clean(context, baselined: tuple[str, ...]) -> None:
    """Disable the rules the `baselined` targets trip in a run against the stand-in (the run the scenario makes),
    so those targets stay clean whatever the rule set grows."""
    disabled: set[str] = set()
    for _ in range(_BASELINE_PASSES):
        baseline = json.loads(
            run_ails(
                context.project, "check", *baselined, "--format", "json", home=context.home, env=context.run_env
            ).stdout
        )
        rules = set(rule_ids_in(baseline["files"]))
        if not rules:
            break
        disabled |= rules
        write_config(context.project, "disabled_rules:\n" + "".join(f"  - {rule}\n" for rule in sorted(disabled)))
    assert disabled, "the baseline run reported no rule on the clean files, so nothing was disabled"
    assert not rules, f"the targets still trip {sorted(rules)} with {sorted(disabled)} disabled"


@given("a named folder holding a scored file with no finding")
def step_folder_with_clean_file(context):
    _stand_in_project(context, "named_folder", finding_on=_BUSY)
    _baseline_clean(context, (_CLEAN,))


@given("a named folder whose files are all scored with no finding")
def step_folder_all_clean(context):
    # The fixture carries no trigger: a plain run reports nothing, with no rule disabled.
    _stand_in_project(context, "named_folder_clean", finding_on=None)


@given("a named folder and a settings file holding a finding")
def step_folder_and_settings(context):
    # The fixture's settings file carries no `permissions` key, which the offline rules report on it. The stand-in
    # leaves it unscored, as a real reply does, so the Config row is the `not scored` one.
    _stand_in_project(context, "named_folder_config", finding_on=_BUSY, unscored=_SETTINGS)
    _baseline_clean(context, (_CLEAN,))


@given("a project of two rules files and a clean settings file")
def step_rules_and_clean_settings(context):
    # As a real reply leaves a settings file, the stand-in gives it no score, so its Config group prints no row.
    _stand_in_project(context, "rules_with_clean_settings", finding_on=None, unscored=_SETTINGS)


@then("the Summary prints a bar for each rules file and no capabilities line")
def step_per_file_bars(context):
    summary = context.plain.stdout[context.plain.stdout.index(_SUMMARY) :]
    for stem in ("security", "testing"):
        assert re.search(rf"^\s+{stem}:\s+[▓░]+\s+\d+\.\d", summary, re.MULTILINE), (
            f"the Summary has no bar for {stem}.md:\n{summary}"
        )
    assert "capabilities:" not in summary, f"the Summary lists capabilities beside per-file bars:\n{summary}"


@then("the Config Summary row reads not scored with its finding count")
def step_config_row_unscored(context):
    plain = context.plain.stdout
    assert "Config" in _unscored_rows(plain), f"the Config Summary row is not `not scored`:\n{plain}"
    found = _summary_rows(plain)["Config"][1]
    assert found == _sections(plain)["Config"][1] > 0, f"the Config row counts {found} findings:\n{plain}"


@given("a named folder and a Copilot main file")
def step_folder_and_copilot_main(context):
    _stand_in_project(context, "named_folder_copilot", finding_on=_BUSY)
    _baseline_clean(context, (_CLEAN,))


@given("a project whose clean settings file is not scored")
def step_unscored_settings(context):
    # The fixture's settings file is clean; the fixture disables `CORE:G:0003` / `CORE:G:0005`, the settings-file
    # rules that would otherwise report on it.
    _stand_in_project(context, "unscored_config_group", finding_on=None, unscored=_SETTINGS)


@when("I run the project in text without -v and in JSON")
def step_text_and_json_project(context):
    _run_text_and_json(context, ())


@then("the text report prints one section and no Summary rows")
def step_one_section_no_rows(context):
    plain = context.plain.stdout
    sections = _sections(plain)
    assert len(sections) == 1, f"the text report prints {sorted(sections)}, not one section"
    rows = _summary_rows(plain)
    assert not rows, f"the Summary shows rows {rows} beside one section:\n{plain[plain.index(_SUMMARY) :]}"


@then("the Scope lists the capabilities")
def step_capabilities_line(context):
    plain = context.plain.stdout
    assert "capabilities:" in plain[plain.index(_SUMMARY) :], f"the Scope has no capabilities line:\n{plain}"


@when("I run the project file, the folder and the Copilot main file in text without -v and in JSON")
def step_text_and_json_with_copilot_main(context):
    _run_text_and_json(context, ("CLAUDE.md", _FOLDER, _COPILOT_MAIN))


@then("the text report lists the Copilot main file in its Main section")
def step_copilot_main_in_main(context):
    sections = _sections(context.plain.stdout)
    assert "Main" in sections, f"the text report prints no Main section: {sorted(sections)}"
    items = sections["Main"][0]
    assert items == 2, f"the Main section holds {items} items, not CLAUDE.md and the Copilot file"
    assert "Nested" not in sections, f"the Copilot main file prints in a Nested section: {sorted(sections)}"
    main = _section(context.plain.stdout, "Main")
    assert "copilot-instructions.md" in main, f"the Main section holds no Copilot card:\n{main}"


@when("I run the project file and the folder in text without -v and in JSON")
def step_text_and_json(context):
    _run_text_and_json(context, ("CLAUDE.md", _FOLDER))


@when("I run the project file, the folder and the settings file in text without -v and in JSON")
def step_text_and_json_with_settings(context):
    _run_text_and_json(context, ("CLAUDE.md", _FOLDER, _SETTINGS))


@then("the text report prints a Config section holding a finding beside another section")
def step_config_section_printed(context):
    sections = _sections(context.plain.stdout)
    assert "Config" in sections, f"the text report prints no Config section: {sorted(sections)}"
    assert sections["Config"][1] > 0, f"the Config section holds no finding: {sections['Config']}"
    assert len(sections) > 1, f"the text report prints only the Config section: {sorted(sections)}"
    in_json = {row["name"]: row for row in json.loads(context.json.stdout)["surface_health"]}
    assert "Config" in in_json, f"JSON surface_health has no Config entry: {sorted(in_json)}"


def _run_text_and_json(context, targets: tuple[str, ...]) -> None:
    """Run `ails check` on `targets` in text and in JSON against the stand-in, into `context.plain` and `.json`."""
    for label in ("plain", "json"):
        context.service.run = label
        extra = ["--format", "json"] if label == "json" else []
        runs = run_ails(context.project, "check", *targets, *extra, home=context.home, env=context.run_env)
        setattr(context, label, runs)
    context.service.run = ""
    assert context.service.diagnoses("plain") and context.service.diagnoses("json"), (
        "a run never reached the service stand-in, so its scores are not the stand-in's"
    )


def _section(stdout: str, label: str) -> str:
    """The text between a group's header (`┌─ <label> (n)`) and its footer."""
    start = stdout.index(f"┌─ {label} (")
    return stdout[start : stdout.index("└─", start)]


def _sections(plain: str) -> dict[str, tuple[int, int]]:
    """Each group section of the text report: its header's item count and its footer's finding count."""
    sections: dict[str, tuple[int, int]] = {}
    for header in _SECTION_HEADER.finditer(plain):
        group = header["group"]
        footer = _SECTION_FOOTER.search(plain, header.end())
        assert footer, f"the {group} section has no `└─ <k> findings` footer"
        assert group not in sections, f"the text report prints the {group} section twice"
        sections[group] = (int(header["items"]), int(footer["n"]))
    return sections


def _summary_rows(plain: str) -> dict[str, tuple[int, int]]:
    """Each Summary surface row: its item count and its finding count (0 when the row shows none)."""
    assert _SUMMARY in plain, f"the text report has no Summary:\n{plain}"
    rows: dict[str, tuple[int, int]] = {}
    for row in _SUMMARY_ROW.finditer(plain, plain.index(_SUMMARY)):
        found = int(row["k"].replace(",", "")) if row["k"] else 0
        rows[row["group"]] = (int(row["items"]), found)
    return rows


def _unscored_rows(plain: str) -> set[str]:
    """The groups whose Summary row reads `not scored`."""
    return {m["group"] for m in _UNSCORED_ROW.finditer(plain, plain.index(_SUMMARY))}


@then("the run reported no finding in any view")
def step_no_finding(context):
    payload = json.loads(context.json.stdout)
    assert payload["file_scores"], "the run scored no file, so a clean run is not shown"
    assert payload["stats"]["total_findings"] == 0, (
        f"JSON reports {payload['stats']['total_findings']} findings: {sorted(set(rule_ids_in(payload['files'])))}"
    )


@then("no fix call to action is printed")
def step_no_call_to_action(context):
    plain = context.plain.stdout
    assert "Findings  0 total" in plain, f"the text summary does not show the clean run:\n{plain}"
    printed = [marker for marker in _CALL_TO_ACTION if marker in plain]
    assert not printed, f"a clean run prints the call to action {printed}:\n{plain}"


@then("the fix call to action is printed")
def step_call_to_action(context):
    plain = context.plain.stdout
    assert any(marker in plain for marker in _CALL_TO_ACTION), f"a run with findings prints no call to action:\n{plain}"


@then("the stderr line, the text sections and JSON name the same files")
def step_same_named_files(context):
    scored = set(json.loads(context.json.stdout)["file_scores"])
    assert scored >= _NAMED, f"the service scored {sorted(scored)}, the named files are {sorted(_NAMED)}"
    # `file_scores` is the run's scored files, the clean one included: the named set every other view must match.
    named = {path for path in scored if path.startswith(f"{_FOLDER}/")}
    listed = set(_CARD.findall(_section(context.plain.stdout, "Standalone")))
    assert listed == named, f"the Standalone section lists {sorted(listed)}, file_scores names {sorted(named)}"
    # The notice line is the first line of the text run's output (the console), the stderr line under `--format json`.
    said = _NAMED_LINE.search(context.plain.stdout)
    assert said, f"no line counts the named files: {context.plain.stdout[:300]!r}"
    assert int(said["n"]) == len(named), f"the notice counts {said['n']} named files, file_scores names {len(named)}"
    in_json = _NAMED_LINE.search(context.json.stderr)
    assert in_json, f"the JSON run's stderr counts no named files: {context.json.stderr!r}"
    assert int(in_json["n"]) == len(named), f"JSON stderr counts {in_json['n']}, file_scores names {len(named)}"


@then("the text total, the section counts and the JSON total agree")
def step_same_count(context):
    total = json.loads(context.json.stdout)["stats"]["total_findings"]
    plain = context.plain.stdout
    line = _FINDINGS_LINE.search(plain)
    assert line, f"the text summary has no Findings line:\n{plain}"
    conventions = int(line["conv"].replace(",", "")) if line["conv"] else 0
    assert int(line["total"].replace(",", "")) == total, f"text says {line['total']} total, JSON says {total}"
    listed = int(line["listed"].replace(",", "")) if line["listed"] else total
    sections = _sections(plain)
    assert sections, "the text report has no group section, so its counts cannot be compared"
    footers = len(_SECTION_FOOTER.findall(plain))
    assert len(sections) == footers, f"{footers} section footers, but only the sections {sorted(sections)} are read"
    in_sections = sum(found for _, found in sections.values())
    assert in_sections == listed, f"sections {sections} hold {in_sections} findings, the Findings line lists {listed}"
    assert listed + conventions == total, f"{listed} listed plus {conventions} folded differ from the total {total}"
    # Every section has a Summary row for the same group, with the same item and finding counts; a report
    # with one section prints no rows (the top score covers it).
    rows = _summary_rows(plain)
    assert rows or len(sections) == 1, f"{sorted(sections)} print, but the Summary has no rows:\n{plain}"
    for group, (items, found) in sections.items() if rows else ():
        row = rows.get(group)
        assert row is not None, (
            f"the {group} section ({items} items, {found} findings) has no Summary row: {rows}\n"
            f"{plain[plain.index(_SUMMARY) :]}"
        )
        assert row == (items, found), (
            f"the {group} Summary row reads {row[0]} items, {row[1]} findings; "
            f"its section reads {items} items, {found} findings"
        )
    # The other way: a row for an unscored group means the report prints that group's section (a clean scored
    # group keeps its row without one).
    stray = _unscored_rows(plain) - set(sections)
    assert not stray, f"Summary rows {sorted(stray)} are not scored and print no section:\n{plain}"
