"""Step definitions for the heal-regression scenarios: a seeded heal record read by a plain `ails check`."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from behave import given, then, when  # type: ignore[import-untyped]
from support import ServiceStandIn, build_project, document, handshake_body, run_ails, service_env

_LINE = "Since the last heal:"
_BROKEN = "# Rules\n\n- Always run tests before commit.\n\nSee [guide](missing/guide.md) and @nothere.md\n"
_RULE = "---\npaths:\n  - 'src/**'\n---\n\n# Style\n\n- Keep lines short.\n\nSee [guide](missing/other.md)\n"


def _rule_counts(context) -> dict[str, dict[str, int]]:
    """Per project-relative file, how many findings each rule has in a plain run of the project."""
    run = run_ails(context.project, "check", "--offline", "--format", "json", home=context.home)
    counts: dict[str, dict[str, int]] = {}
    for file, record in document(run).get("files", {}).items():
        for finding in record.get("findings", []):
            per_rule = counts.setdefault(file, {})
            per_rule[finding["rule"]] = per_rule.get(finding["rule"], 0) + 1
    return counts


@given("a git project with two files that have findings")
def step_two_files(context):
    context.project = build_project(context.tmpdir)
    (context.project / "CLAUDE.md").write_text(_BROKEN, encoding="utf-8")
    rules = context.project / ".claude" / "rules"
    rules.mkdir(parents=True)
    (rules / "style.md").write_text(_RULE, encoding="utf-8")
    context.counts = _rule_counts(context)
    assert "CLAUDE.md" in context.counts, context.counts
    assert ".claude/rules/style.md" in context.counts, context.counts


@given('a heal record that holds "{regressed}" with no findings and "{steady}" as the run finds it')
def step_seed_record(context, regressed, steady):
    context.regressed, context.steady = regressed, steady
    healed_at = datetime.now(UTC).isoformat()
    record = {
        "files": {
            regressed: {"score": None, "rules": {}, "healed_at": healed_at},
            steady: {"score": None, "rules": context.counts[steady], "healed_at": healed_at},
        }
    }
    path = context.project / ".ails" / "reports" / "heal-latest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record), encoding="utf-8")


def _lines(context) -> list[str]:
    return [line.strip() for line in (context.result.stdout + context.result.stderr).splitlines() if _LINE in line]


@then('the output has one "Since the last heal:" line, for "{name}", naming its findings back')
def step_one_line(context, name):
    lines = _lines(context)
    assert len(lines) == 1, lines
    assert name in lines[0] and "findings back:" in lines[0], lines[0]
    assert any(f"{rule} +{n}" in lines[0] for rule, n in context.counts[name].items()), lines[0]


@then('the output has no "Since the last heal:" line')
def step_no_line(context):
    assert not _lines(context), _lines(context)


@then('the JSON "heal_regressions" names only "{name}" with the rules that grew')
def step_json_names(context, name):
    entries = document(context.result)["heal_regressions"]
    assert [e["file"] for e in entries] == [name], entries
    assert entries[0]["rules"] == context.counts[name], entries


@then('the JSON "heal_regressions" is empty')
def step_json_empty(context):
    assert document(context.result)["heal_regressions"] == []


# A notes file with no commands, testing or layout sections, so the missing-section findings fire on it.
_NOTES = "# Notes\n\nThis service handles orders for the shop.\n\nIt talks to the billing system.\n"


@given('a git project with a "prompts/copy.md" that no agent loads and a service that signs the caller in')
def step_copy_and_service(context):
    context.project = build_project(context.tmpdir)
    (context.project / "CLAUDE.md").write_text(_NOTES, encoding="utf-8")
    (context.project / "prompts").mkdir()
    (context.project / "prompts" / "copy.md").write_text(_NOTES, encoding="utf-8")
    # A reply that carries a workflow with no fixes: the heal pass runs and writes nothing.
    reply = (200, {"tier": "pro", "report": {"per_file": []}, "workflow": {"locations": [], "listed": []}})
    server = ServiceStandIn((200, handshake_body("ok")), reply)
    context.service = server
    context.add_cleanup(server.shutdown)
    context.add_cleanup(server.server_close)


@when('I run "ails check" on "{target}" with the heal preview')
def step_run_heal_preview(context, target):
    context.result = run_ails(
        context.project,
        "check",
        target,
        "--heal",
        "--dry-run",
        home=context.home,
        env={**service_env(context.service.url), "AILS_API_KEY": "rai_not_a_real_key"},
    )


@when('I preview the heal of the two files "{first}" and "{second}"')
def step_run_heal_preview_two(context, first, second):
    context.result = run_ails(
        context.project,
        "check",
        first,
        second,
        "--heal",
        "--dry-run",
        home=context.home,
        env={**service_env(context.service.url), "AILS_API_KEY": "rai_not_a_real_key"},
    )


@then('each missing-section suggestion is named once for "{first}" and once for "{second}"')
def step_suggestions_named_per_file(context, first, second):
    text = context.result.stdout + context.result.stderr
    lines = [line.strip() for line in text.splitlines()]
    suggestions = [line for line in lines if " — add " in line and not line.startswith("│")]
    assert suggestions, text
    assert any("— add ## Commands" in line for line in suggestions), text
    for name in (first, second):
        assert any(line.startswith(f"{name} — add ") for line in suggestions), (name, suggestions)
    assert all(line.startswith((f"{first} — add ", f"{second} — add ")) for line in suggestions), suggestions
    # The text wraps at a width the file name shifts, so a section is keyed by its first words.
    named_by_section: dict[str, list[str]] = {}
    for line in suggestions:
        name, _, rest = line.partition(" — add ")
        named_by_section.setdefault(rest[:30], []).append(name)
    per_section = list(named_by_section.items())
    assert per_section, suggestions
    for section, named in per_section:
        assert sorted(named) == sorted([first, second]), (section, named)


@then('every missing-section suggestion names "{name}"')
def step_suggestions_name(context, name):
    text = context.result.stdout + context.result.stderr
    lines = [line.strip() for line in text.splitlines()]
    suggestions = [line for line in lines if " — add " in line and not line.startswith("│")]
    assert suggestions, text
    assert any("— add ## Commands" in line for line in suggestions), text
    assert all(line.startswith(f"{name} — add ") for line in suggestions), suggestions
