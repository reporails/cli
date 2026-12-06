"""Step definitions for the `ails check` named-target scenarios: named files and folders no agent loads,
capability-or-folder words, unknown capabilities and the JSON format version."""

from __future__ import annotations

from functools import cache
from pathlib import Path

from behave import given, then, when  # type: ignore[import-untyped]
from support import build_project, document, run_ails, run_mcp_validate, write_claude

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.rules.registry import load_rules
from tests.content_trigger import CONTENT_RULE as _TRIGGER_RULE
from tests.content_trigger import TRIGGER_PROMPT as _PROMPT
from tests.dead_link_trigger import DEAD_LINK_PROMPT as _DEAD_LINK_PROMPT

_PROSE = "# Review\n\nAlways review the code carefully before you approve a change.\n"
_CLAUDE = "# Project\n\n- Always run the tests before you commit.\n"
# A main instruction file body that several core content rules report on and no link, hedge or path reaches.
# It has one heading and no prohibition, so the rules that require layered headings or explicit prohibitions
# (`CORE:C:0019`, `CORE:C:0037`, `CORE:S:0016`, which select a main file by its `singleton` cardinality) report on it.
_MAIN_BODY = "# Notes\n\n" + "".join(f"- Always run `make check{n}` before you merge a change.\n" for n in range(1, 13))
_PNG = b"\x89PNG\r\n\x1a\n"
_PATH_SCOPED_RULES = ("CLAUDE:S:0012", "CORE:S:0038", "CORE:S:0026")


def _output(context) -> str:
    return " ".join((context.result.stdout + context.result.stderr).split())


def _run(context, target: str, fmt: str, agent: str | None = None):
    args = ["check", target, "--format", fmt, "--offline"]
    if agent:
        args += ["--agent", agent]
    context.result = run_ails(context.project, *args, home=context.home)


@given('a git project with a "prompts/review.md" that no agent loads')
def step_unloaded_prompt(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "review.md").write_text(_PROMPT, encoding="utf-8")


@given('a git project whose CLAUDE.md and "prompts/copy.md", a file no agent loads, hold the same instructions')
def step_copy_of_main(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _MAIN_BODY)
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "copy.md").write_text(_MAIN_BODY, encoding="utf-8")


@given(
    'a git project whose CLAUDE.md and the "prompts" folder files "copy.md" and "copy2.md", files no agent loads, hold'
    " the same instructions"
)
def step_two_copies_of_main(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _MAIN_BODY)
    (context.project / "prompts").mkdir()
    for name in ("copy.md", "copy2.md"):
        (context.project / "prompts" / name).write_text(_MAIN_BODY, encoding="utf-8")


@when("I keep the client check count")
def step_keep_client_checks(context):
    context.kept_client_checks = document(context.result)["stats"]["client_check_count"]


@then("the json client check count is {times:d} times the kept one, which is above zero")
def step_client_checks_equal(context, times):
    # Each file's content-rule checks add to the count, so a run over N copies holds N times the kept run's.
    assert context.kept_client_checks > 0, context.kept_client_checks
    stats = document(context.result)["stats"]
    assert stats["client_check_count"] == times * context.kept_client_checks, (stats, context.kept_client_checks)


@then('"{name}" carries findings of "{first}", "{second}" and "{third}"')
def step_carries_three_rules(context, name, first, second, third):
    rules = _rules_of(context, name, first)
    missing = {first, second, third} - rules
    assert not missing, f"{name} carries no {sorted(missing)} finding; its rules: {sorted(rules)}"


@given('a git project whose CLAUDE.md links "prompts/review.md" under generic_scanning')
def step_linked_prompt(context):
    context.project = build_project(context.tmpdir / "linked")
    write_claude(context.project, _CLAUDE + "\nSee [the review prompt](prompts/review.md).\n")
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "review.md").write_text(_DEAD_LINK_PROMPT, encoding="utf-8")
    (context.project / ".ails").mkdir()
    (context.project / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")


@given('a git project with an "assets" folder holding only an image')
def step_assets_project(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)
    (context.project / "assets").mkdir()
    (context.project / "assets" / "logo.png").write_bytes(_PNG)


@given('a git copilot project with a "prompts" folder')
def step_copilot_project(context):
    context.project = build_project(context.tmpdir)
    (context.project / ".github").mkdir()
    (context.project / ".github" / "copilot-instructions.md").write_text(_CLAUDE, encoding="utf-8")
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "review.prompt.md").write_text(_PROSE, encoding="utf-8")
    (context.project / ".github" / "prompts").mkdir()
    (context.project / ".github" / "prompts" / "plan.prompt.md").write_text(_PROSE, encoding="utf-8")


@given('a git project that sets exclude_dirs to "prompts", a folder holding "review.md"')
def step_excluded_prompts(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "review.md").write_text(_PROSE, encoding="utf-8")
    (context.project / ".ails").mkdir()
    (context.project / ".ails" / "config.yml").write_text("exclude_dirs: [prompts]\n", encoding="utf-8")


@given('a git project whose CLAUDE.md imports "docs/extra.md" under generic_scanning')
def step_imported_doc(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE + "\n@docs/extra.md\n")
    (context.project / "docs").mkdir()
    (context.project / "docs" / "extra.md").write_text(_PROMPT, encoding="utf-8")
    (context.project / ".ails").mkdir()
    (context.project / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")


@given('a git project whose CLAUDE.md imports "docs/extra.md" and sets no generic_scanning')
def step_imported_doc_unscanned(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE + "\n@docs/extra.md\n")
    (context.project / "docs").mkdir()
    (context.project / "docs" / "extra.md").write_text(_PROMPT, encoding="utf-8")


def _linked_project(context, scanning: bool):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE + "\nSee [p](prompts/linked.md).\n")
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "linked.md").write_text(_DEAD_LINK_PROMPT, encoding="utf-8")
    if scanning:
        (context.project / ".ails").mkdir()
        (context.project / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")


@given('a git project whose CLAUDE.md links "prompts/linked.md" and sets no generic_scanning')
def step_linked_unscanned(context):
    _linked_project(context, False)


@given('a git project whose CLAUDE.md links "prompts/linked.md" and sets generic_scanning')
def step_linked_scanned(context):
    _linked_project(context, True)


@then('"{name}" is called standalone in the text run')
def step_is_standalone(context, name):
    output = _output(context)
    said = (
        f"{name} is not loaded by any agent in this project; "
        "checked on its own, without a score or cross-file findings."
    )
    assert said in output, output


@when('I run "ails check" as text on the named targets "{first}" and "{second}"')
def step_run_two_named_text(context, first, second):
    context.result = run_ails(context.project, "check", first, second, "--offline", home=context.home)


@then('"{name}" is not called standalone in the text run')
def step_not_standalone(context, name):
    output = _output(context)
    assert "Standalone" not in output and "checked and scored on its own" not in output, output


@given('a git project with a "prompts/Up.MD" file')
def step_upper_md(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "Up.MD").write_text(_PROSE, encoding="utf-8")


@given("a git copilot project with no skill files")
def step_copilot_no_skills(context):
    context.project = build_project(context.tmpdir)
    (context.project / ".github").mkdir()
    (context.project / ".github" / "copilot-instructions.md").write_text(_CLAUDE, encoding="utf-8")


@when('I run "ails check" on the named target "{target}" as {fmt}')
def step_run_named(context, target, fmt):
    _run(context, target, fmt)


@when('I run "ails check" with agent "{agent}" on the named target "{target}" as {fmt}')
def step_run_named_agent(context, target, agent, fmt):
    _run(context, target, fmt, agent)


@when('I run "ails check" with no target as {fmt}')
def step_run_no_target_fmt(context, fmt):
    context.result = run_ails(context.project, "check", "--format", fmt, "--offline", home=context.home)


@given('a git project with a "docs" folder holding "guide.md"')
def step_docs_folder(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)
    (context.project / "docs").mkdir()
    (context.project / "docs" / "guide.md").write_text(_PROMPT, encoding="utf-8")


@when('I run "ails check" on the named targets "{first}" and "{second}" as {fmt}')
def step_run_two_named(context, first, second, fmt):
    context.result = run_ails(context.project, "check", first, second, "--format", fmt, "--offline", home=context.home)


@then("the exit code is {code:d}")
def step_exit_code(context, code):
    assert context.result.returncode == code, (context.result.returncode, _output(context))


@cache
def _content_stage_rules() -> frozenset[str]:
    """The ids of the loaded rules with a content-query check: the rules that read the mapped sentences of a
    file, so a finding of one proves the content stage ran on that file."""
    ids = frozenset(
        rule_id
        for rule_id, rule in load_rules(RunContext()).items()
        if any(check.type == "content_query" for check in rule.checks)
    )
    assert ids, "no loaded rule carries a content_query check"
    return ids


def _rules_of(context, name, wanted):
    """The rule ids reported for `name`; a file with no entry in the `files` map fails naming the file and the
    `wanted` rule it should carry, and is never read as empty."""
    files = document(context.result)["files"]
    assert name in files, f"{name} has no findings entry, so no {wanted} finding; files = {sorted(files)}"
    return {f["rule"] for f in files[name]["findings"]}


@then('"{name}" carries a "{rule}" finding')
def step_carries_rule(context, name, rule):
    rules = _rules_of(context, name, rule)
    assert rule in rules, f"{name} carries no {rule} finding; its rules: {sorted(rules)}"


@then('"{name}" carries a content-stage finding')
def step_carries_content_stage(context, name):
    rules = _rules_of(context, name, "a content-stage")
    assert rules & _content_stage_rules(), (
        f"{name} carries no finding of a content-stage rule; its rules: {sorted(rules)}"
    )


@then('the text run of "{name}" shows it in the Standalone panel')
def step_standalone_panel(context, name):
    context.result = run_ails(context.project, "check", name, "--offline", home=context.home)
    assert "Standalone" in _output(context), _output(context)


def _finding_set(context, name):
    entry = document(context.result)["files"].get(name)
    assert entry is not None, sorted(document(context.result)["files"])
    return sorted((f["rule"], f["line"], f["severity"]) for f in entry["findings"])


@then('no path-scoped rule file rule is reported for "{name}"')
def step_no_path_scoped_rule(context, name):
    rules = _rules_of(context, name, "a finding to check the path-scoped rules against")
    assert not rules & set(_PATH_SCOPED_RULES), sorted(rules)


@given('a git project whose ".claude" folder holds a rule, a worktree copy and a plan file')
def step_claude_folder_working_copies(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)
    for rel in (".claude/rules/style.md", ".claude/worktrees/w1/README.md", ".claude/worktrees/w1/docs/guide.md"):
        (context.project / rel).parent.mkdir(parents=True, exist_ok=True)
        (context.project / rel).write_text(_PROSE, encoding="utf-8")
    (context.project / ".claude" / "plans").mkdir()
    (context.project / ".claude" / "plans" / "p.md").write_text(_PROSE, encoding="utf-8")


@then('the json files map holds no file under "{first}" or "{second}"')
def step_files_not_under(context, first, second):
    files = sorted(document(context.result)["files"])
    assert files, "the run reported no file at all, so leaving a folder out proves nothing"
    assert not [f for f in files if f.startswith((first, second))], files


@when('I keep the finding set of "{name}"')
def step_keep_findings(context, name):
    context.kept_findings = _finding_set(context, name)


@then('the finding set of "{name}" equals the kept one')
def step_findings_equal(context, name):
    assert context.kept_findings, "the named run found nothing to compare"
    assert _finding_set(context, name) == context.kept_findings, (_finding_set(context, name), context.kept_findings)


@then('"{name}" is in the Referenced panel with no score of its own')
def step_referenced_unscored(context, name):
    data = document(context.result)
    assert name not in data["file_scores"], data["file_scores"]
    text = run_ails(context.project, "check", "--offline", home=context.home)
    out = " ".join(text.stdout.split())
    assert "Referenced" in out and name in out.split("Referenced", 1)[1], out


@then("the output does not ask to create a CLAUDE.md")
def step_no_create_hint(context):
    assert "Create a CLAUDE.md" not in _output(context), _output(context)


@then('the json not_evaluated lists "{name}" with the reason "{reason}"')
def step_not_evaluated_target(context, name, reason):
    items = document(context.result)["not_evaluated"]
    assert {"kind": "file", "file": name, "reason": reason} in items, items


@then('the json not_evaluated lists the capability "{name}" with the reason "{reason}"')
def step_not_evaluated_capability(context, name, reason):
    items = document(context.result)["not_evaluated"]
    assert {"kind": "capability", "capability": name, "reason": reason} in items, items


@then('the output names "{name}" as not checked and does not ask to create a CLAUDE.md')
def step_names_unchecked(context, name):
    out = _output(context)
    assert name in out and "not checked" in out, out
    assert "Create a CLAUDE.md" not in out and "Create an AGENTS.md" not in out, out


@then('the json notices say "{word}" was read as the capability, not the folder')
def step_json_clash(context, word):
    texts = [n["text"] for n in document(context.result)["notices"]]
    assert any(f"`{word}` is both a capability" in t and "read as the capability" in t for t in texts), texts


@then('the output says "{word}" was read as the capability, not the folder')
def step_text_clash(context, word):
    out = _output(context)
    assert f"`{word}` is both a capability" in out and "read as the capability" in out, out


@then("the json format_version is {version:d}")
def step_format_version(context, version):
    assert document(context.result)["format_version"] == version, list(document(context.result))


@then('the text run of "{name}" shows it as Imported and not as an unlisted file')
def step_imported_panel(context, name):
    context.result = run_ails(context.project, "check", name, "--offline", home=context.home)
    out = _output(context)
    assert "Imported" in out and "Referenced" not in out, out
    assert "is not an instruction file" not in out and "is not loaded by" not in out, out


@then('the output names "{name}" as not checked')
def step_names_unchecked_only(context, name):
    out = _output(context)
    assert name in out and "not checked" in out, out


@then('the output says the markdown of "{name}" is left out by exclude_dirs')
def step_excluded_text(context, name):
    out = _output(context)
    assert f"{name} not checked" in out and "exclude_dirs" in out and "holds no markdown" not in out, out


@then("the output does not ask to create an instruction file")
def step_no_create_any(context):
    assert "to get started" not in _output(context), _output(context)


@given('a git project whose "linked" folder links to a folder outside it that holds "notes.md"')
def step_linked_folder_outside(context):
    context.project = build_project(context.tmpdir / "proj")
    write_claude(context.project, _CLAUDE)
    outside = context.tmpdir / "outside" / "ext"
    outside.mkdir(parents=True)
    (outside / "notes.md").write_text(_PROMPT, encoding="utf-8")
    (context.project / "linked").symlink_to(outside, target_is_directory=True)


@then('the json checks a file named "{name}" and lists "{target}" as not checked for no reason')
def step_checks_file_not_listed(context, name, target):
    doc = document(context.result)
    checked = [key for key in doc["files"] if key.endswith(name)]
    assert checked, f"no file named {name} was checked; files = {sorted(doc['files'])}"
    context.execute_steps(f'Then "{checked[0]}" carries a "{_TRIGGER_RULE}" finding')
    assert target not in [item.get("file") for item in doc["not_evaluated"]], doc["not_evaluated"]


_BROKEN_HOOKS = (
    '{"hooks": {"PretoolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]}]}}\n'
)


@given('a project "proj" elsewhere with a ".claude/settings.json" and a folder outside it')
def step_other_project_settings(context):
    proj = context.tmpdir / "elsewhere" / "proj"
    (proj / ".claude").mkdir(parents=True)
    write_claude(proj, _CLAUDE)
    (proj / ".claude" / "settings.json").write_text(_BROKEN_HOOKS, encoding="utf-8")
    context.config_file = str((proj / ".claude" / "settings.json").resolve())
    context.project = context.tmpdir / "outside"
    context.project.mkdir()


@given('a git project and a user-level "~/.claude/settings.json" beside a user CLAUDE.md')
def step_user_settings(context):
    (context.home / ".claude").mkdir(parents=True)
    write_claude(context.home / ".claude", _CLAUDE)
    (context.home / ".claude" / "settings.json").write_text(_BROKEN_HOOKS, encoding="utf-8")
    context.config_file = str(context.home / ".claude" / "settings.json")
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _CLAUDE)


@when('I run "ails check" on that settings file as {fmt}')
def step_run_config_file(context, fmt):
    _run(context, context.config_file, fmt)


@then('the json not_evaluated lists that settings file with the reason "{reason}"')
def step_config_not_evaluated(context, reason):
    doc = document(context.result)
    assert doc["files"] == {}, sorted(doc["files"])
    assert doc["not_evaluated"] == [{"kind": "file", "file": context.config_file, "reason": reason}], doc[
        "not_evaluated"
    ]


@then("the output says to run ails check in that project's folder")
def step_points_at_its_project(context):
    out = _output(context)
    assert f"{context.config_file} not checked:" in out, out
    assert "run ails check in that project's folder" in out, out


@then('the json checks "{name}" and lists nothing as not checked')
def step_checked_nothing_unlisted(context, name):
    doc = document(context.result)
    assert name in doc["files"], sorted(doc["files"])
    assert not [i for i in doc["not_evaluated"] if "reason" in i], doc["not_evaluated"]


@given('an empty git project "{name}" and a git project beside it to run from')
def step_empty_project_beside(context, name):
    context.empty_project = build_project(context.tmpdir / name)
    context.project = build_project(context.tmpdir / "runner")
    write_claude(context.project, _CLAUDE)


@when('I run "ails check" on the empty project by its path as {fmt}')
def step_run_empty_by_path(context, fmt):
    _run(context, str(context.empty_project), fmt)


@given('an empty git project with a "docs" folder holding only "readme.txt"')
def step_empty_project_docs(context):
    context.project = build_project(context.tmpdir)
    (context.project / "docs").mkdir()
    (context.project / "docs" / "readme.txt").write_text("hello\n", encoding="utf-8")


@then("the output says no instruction files were found and asks to create an AGENTS.md")
def step_usual_empty_run(context):
    out = _output(context)
    assert "No instruction files found." in out and "Level: L0" in out, out
    assert "Create an AGENTS.md to get started." in out, out


@then("the output lists no target as not checked")
def step_nothing_unchecked(context):
    assert "not checked" not in _output(context), _output(context)


@then("the json not_evaluated is empty")
def step_json_not_evaluated_empty(context):
    assert document(context.result)["not_evaluated"] == [], document(context.result)["not_evaluated"]


# A prompt with one hedge word, reported as `CORE:C:0043`, and one dead link, which `CORE:S:0056` would report if links
# were checked in a file no agent loads: the scenario asserts the first finding present and the second absent.
_NAMED_PROMPT = "# {name} prompt\n\nYou should probably try to check the code carefully.\nSee [notes](missing.md).\n"
_NAMED_CLAUDE = "# Project\n\nRun `uv run pytest` before every commit.\n\nNEVER edit files under `dist/`.\n"


@given('a git project with CLAUDE.md and prompts "review.md", "plan.md" and "fix.md" that no agent loads')
def step_named_prompts_project(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _NAMED_CLAUDE)
    (context.project / "prompts").mkdir()
    for name in ("review", "plan", "fix"):
        (context.project / "prompts" / f"{name}.md").write_text(_NAMED_PROMPT.format(name=name), encoding="utf-8")


def _run_api(context, targets, fmt):
    context.result = run_ails(
        context.project, "check", *targets, "--format", fmt, home=context.home, env=context.run_env
    )


@when('I run "ails check" against the local api on the named target "{target}" as {fmt}')
def step_run_api_named(context, target, fmt):
    _run_api(context, [target], fmt)


@when('I run "ails check" against the local api on the named targets "{a}" "{b}" "{c}" "{d}" as {fmt}')
def step_run_api_batch(context, a, b, c, d, fmt):
    _run_api(context, [a, b, c, d], fmt)


@then('"{name}" is scored and carries "{rule}" and not "{absent}"')
def step_scored_with_rule(context, name, rule, absent):
    data = document(context.result)
    assert name in data["file_scores"], data["file_scores"]
    rules = {r for r, _, _ in _finding_set(context, name)}
    assert rule in rules and absent not in rules, sorted(rules)


@when('I keep the score of "{name}"')
def step_keep_score(context, name):
    context.kept_score = document(context.result)["file_scores"][name]


@then('every prompts file is scored and the score of "{name}" equals the kept one')
def step_batch_scores(context, name):
    scores = document(context.result)["file_scores"]
    for prompt in ("prompts/review.md", "prompts/plan.md", "prompts/fix.md"):
        assert prompt in scores, scores
    assert scores[name] == context.kept_score, (scores, context.kept_score)


# -- one class per named file: validate and check agree, a link does not load a file, one notice --


@given('a git project whose CLAUDE.md is a link to "docs/main.md"')
def step_linked_claude(context):
    context.project = build_project(context.tmpdir)
    (context.project / "docs").mkdir()
    (context.project / "docs" / "main.md").write_text(_NAMED_CLAUDE, encoding="utf-8")
    (context.project / "CLAUDE.md").symlink_to(Path("docs") / "main.md")  # a `/` in a link target breaks it on Windows


def _validate(context, arguments):
    context.mcp_reply = run_mcp_validate(
        context.project,
        home=context.home,
        env={"AILS_OFFLINE": "1", "AILS_PROJECT_DIR": str(context.project)},
        arguments={**arguments, "full": True},
    )


@when('MCP validate checks the path "{name}"')
def step_validate_path(context, name):
    _validate(context, {"path": str(context.project / name)})


@when('MCP validate checks the project with targets "{name}"')
def step_validate_targets(context, name):
    _validate(context, {"path": str(context.project), "targets": [name]})


def _surfaces(payload):
    return [s["name"] for s in payload.get("surface_health", [])]


def _rules_by_file(payload):
    return {path: sorted(f["rule"] for f in entry["findings"]) for path, entry in payload.get("files", {}).items()}


@then("the validate reply has the findings of the check and a Main surface")
def step_validate_matches_check(context):
    checked = _rules_by_file(document(context.result))
    assert checked, "the check found nothing to compare"
    assert _rules_by_file(context.mcp_reply) == checked, (_rules_by_file(context.mcp_reply), checked)
    assert _surfaces(context.mcp_reply) == ["Main"], _surfaces(context.mcp_reply)


@then("the validate reply shows an Imported surface")
def step_validate_imported(context):
    assert "Imported" in _surfaces(context.mcp_reply), _surfaces(context.mcp_reply)


@then('"{name}" is checked and carries no "{rule}"')
def step_carries_no_rule(context, name, rule):
    rules = _rules_of(context, name, _TRIGGER_RULE)
    assert _TRIGGER_RULE in rules, (
        f"{name} was not checked: it carries no {_TRIGGER_RULE} finding; rules: {sorted(rules)}"
    )
    assert rule not in rules, sorted(rules)


@given('a git project with CLAUDE.md and an unlisted "docs/agents/reviewer.md"')
def step_unlisted_agents_folder(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _NAMED_CLAUDE)
    (context.project / "docs" / "agents").mkdir(parents=True)
    (context.project / "docs" / "agents" / "reviewer.md").write_text(_PROMPT, encoding="utf-8")


@then("the text run shows no Agents surface and counts no agent")
def step_no_agents(context):
    output = _output(context)
    assert "Agents (" not in output and "1 agent" not in output, output
    assert "Standalone" in output, output


@then('the text run shows "{name}" in the Referenced panel')
def step_in_referenced_panel(context, name):
    output = _output(context)
    assert "Referenced" in output and name in output.split("Referenced", 1)[1], output
    assert "Standalone" not in output and "checked and scored on its own" not in output, output


@given("a git project with four prompts no agent loads")
def step_four_prompts(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _NAMED_CLAUDE)
    (context.project / "prompts").mkdir()
    for name in ("a", "b", "c", "d"):
        (context.project / "prompts" / f"{name}.md").write_text(_NAMED_PROMPT.format(name=name), encoding="utf-8")


@then("one notice says 4 named files are not loaded by any agent in this project")
def step_one_count_notice(context):
    lines = [line for line in (context.result.stdout + context.result.stderr).splitlines() if "not loaded by" in line]
    assert len(lines) == 1 and "4 named files are not loaded by any agent in this project" in lines[0], lines


@given('a git project with CLAUDE.md and a ".github/copilot-instructions.md"')
def step_claude_and_copilot(context):
    context.project = build_project(context.tmpdir)
    write_claude(context.project, _NAMED_CLAUDE)
    (context.project / ".github").mkdir()
    (context.project / ".github" / "copilot-instructions.md").write_text(_PROMPT, encoding="utf-8")


@then('the output does not say "{name}" is not loaded')
def step_not_unloaded(context, name):
    output = _output(context)
    assert "not loaded by" not in output and "Standalone" not in output, output


@then('the output reports "{name}" not evaluated because Copilot loads it')
def step_other_agent_row(context, name):
    data = document(context.result)
    row = {"kind": "file", "file": name, "reason": "other_agent", "agent": "copilot"}
    assert row in data["not_evaluated"], data["not_evaluated"]
