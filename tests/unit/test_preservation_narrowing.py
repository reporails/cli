"""Preservation on the real mapper: a rewrite that ties a rule about a whole class to one named
construct is reported as narrowed, a sentence split that leaves a fragment behind is reported as
dangling, and a construct added to a rule without narrowing it is listed."""

from __future__ import annotations

import pytest

from tests.unit.test_preservation import _compare_edit

_PLAN_1 = "Plan the change, then act on sensible defaults and present finished work; do not re-ask at every gate."
_PLAN_2 = "Once a direction is approved, carry it to completion. Collapse multi-step approvals into one."


_LINK = (
    "- [Release process](release_process.md) — the maintainers designed this release process; "
    "treat the process as deliberate intent — "
)
_ROLE = (
    "You are a release author: you read the request, classify the change into one of the "
    "four change types (per `docs/changes.md`), and write or update the matching "
    "entry at its canonical path."
)
_SERIES_HEAD = (
    "Lint every changed file with the shared config (`docs/lint.md`), "
    "cache the results between builds until the next deploy"
)
_SERIES = _SERIES_HEAD + ", and report a failing check as a blocked release."
_SERIES_CUT = _SERIES_HEAD + ". Report a failing check as a blocked release."
_SEMI = _SERIES_HEAD.replace("), cache", "), and cache") + "; report a failing check as a blocked release."
_RELEASER = (
    "You are the release manager: you check the build status, sort the failures into one of "
    "three buckets (per `docs/triage.md`), and file or update the matching ticket in the tracker."
)
_ORIENT = (
    "Load targeted briefing: read the overview at `docs/index.md` as the base, read exactly "
    "the artifacts the invocation names, load a live recent-work seed, and synthesize the set "
    "into one snapshot."
)


_UNRELATED = "\n\nRun the tests before you push.\n"


_SPEC = (
    "Write the test plan and decide WHICH cases to run; the developers own HOW within their team, "
    "and the manager files the plan in the tracker."
)


_NEIGHBOUR = (
    "Keep the test plan current: scope, owners, dates. "
    "Write the test plan and decide WHICH cases to run; the developers own HOW within their team, "
    "and the manager files the plan in the tracker. Add the standard header to each page."
)


_CODE_SPLITS = [
    (
        "Write each failing step as a line or a `step: <name> \u2014 <reason>` entry, "
        "and put the summary at the end; keep the raw log in the artifact folder.",
        "Write each failing step as a line or a `step: <name> \u2014 <reason>` entry."
        "\n\nPut the summary at the end.\n\nKeep the raw log in the artifact folder.",
    ),
    (
        "Read `docs:guides/install` before changing any build script (shell scripts, makefiles), "
        "and add `docs:guides/cache` for slow builds.",
        "Read `docs:guides/install` before changing any build script (shell scripts, makefiles)."
        "\n\nAdd `docs:guides/cache` for slow builds.",
    ),
    (
        "Mark flaky tests by adding a `flaky:` tag to the test name; the nightly report lists "
        "every marked test (see ticket 9), so do not keep a separate list.",
        "Mark flaky tests by adding a `flaky:` tag to the test name; the nightly report lists "
        "every marked test (see ticket 9).\n\nDo not keep a separate list.",
    ),
    (
        "**`/deploy <env>`** \u2014 copy the build to the matching host (e.g. `which host is next?`), "
        "then restart the service (the last step; see `## Rollout`).",
        "**`/deploy <env>`** \u2014 copy the build to the matching host (e.g. `which host is next?`)."
        "\n\nThen restart the service (the last step; see `## Rollout`).",
    ),
    (
        "Read the plan, write the code, then run the tests, and commit the change.",
        "Read the plan, write the code.\n\nThen run the tests and commit the change.",
    ),
]


_PUNCT_BEFORE = "Pass `--scope` (incl. `.`) to override the default. Run it with `make` and `lint`, then check `out`.\n"
_PUNCT_SPLIT = (
    "Pass `--scope` (incl. `.`) to override the default. Run it with `make`. Run it with `lint`. Then check `out`.\n"
)


_INTENT = (
    "- [Workflow vision since 2025-11](user_workflow_vision_since_2025_11.md) — the user dreamed/designed "
    "this build/release workflow since Nov 2025; "
    "treat the architecture as deliberate intent — ask, don't refactor.\n"
)


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_lead_in_sentence_with_every_item_as_its_own_sentence_is_no_fragment(tmp_path) -> None:
    after = _INTENT.replace(
        "deliberate intent — ask, don't refactor.",
        "deliberate intent. Ask the user about the architecture. *Do not refactor the architecture.*",
    )
    result = _compare_edit(tmp_path, _INTENT, after)
    assert result["dangling_fragments"] == []


_PO_BEFORE = (
    "- Hand release-notes and build-work to the `reviewer` for cross-team filing at `work/<team>/`; "
    "routing through one owner keeps the build queue coherent. "
    "*Do not file plans directly into another team's surfaces, bypassing the `reviewer`.*"
)
_UX_BEFORE = (
    "- Frame each UX recommendation as one rationale-led `proposal` naming the interaction-shape alternative "
    "it sacrifices, keeping the user the decider. "
    "*Do not present a menu of N options absent genuine `AskUserQuestion` equipoise.*"
)


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
@pytest.mark.parametrize(
    ("before", "after"),
    [
        (_PO_BEFORE, _PO_BEFORE.replace("file plans", "file release-notes or build-work plans")),
        (_UX_BEFORE, _UX_BEFORE.replace("present a menu", "present a UX recommendation as a menu")),
    ],
)
def test_a_qualifier_on_a_general_noun_narrows_even_when_the_line_uses_its_words(tmp_path, before, after) -> None:
    ground = "\n\nThe `reviewer` and `AskUserQuestion` exist.\n"
    result = _compare_edit(tmp_path, before + ground, after + ground)
    assert result["narrowed_instructions"]
    assert result["ok"] is False


_MEMORY_BEFORE = (
    "Re-run `/refresh` at each session source; a prior session's briefing does not carry forward.\n"
    "*Do not treat a recalled memory or a prior-turn summary as a substitute for the live `/refresh` load.*\n"
)


_THEN_BEFORE = (
    "*Do not silently skip an entry that fails to load \u2014 name the missing key and the paths tried, "
    "then ask the maintainer; do not add a fallback path \u2014 the loader is strict.*\n"
)


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_a_sentence_that_starts_with_then_is_a_fragment_of_the_sentence_it_continued() -> None:
    from reporails_cli.core.heal.preservation.fragments import rewrite_cut

    before = _THEN_BEFORE.strip()
    cut = before.replace("tried, then", "tried.* *Then").replace("maintainer;", "maintainer.*").replace("; do", " do")
    assert rewrite_cut(before, cut.replace("maintainer.* do", "maintainer.* *Do")) == "step"
    assert rewrite_cut("Run the tests, then fix every failure.", "Run the tests. Then fix every failure.") == "step"


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_a_then_sentence_the_author_already_wrote_alone_is_no_fragment() -> None:
    from reporails_cli.core.heal.preservation.fragments import rewrite_cut

    same = "Run the tests. Then fix every failure."
    assert rewrite_cut(same, same) == ""
    assert rewrite_cut(same, "Run the tests.  Then fix every failure.") == ""


def rewrite_cut_of(line: str) -> str:
    from reporails_cli.core.heal.preservation.fragments import rewrite_cut

    return rewrite_cut(line, line)


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.parametrize(
    "after",
    [
        "Run the tests. Then, fix every failure.",
        "Run the tests. And then fix every failure.",
    ],
)
def test_a_then_step_with_a_comma_or_and_is_still_a_step(after: str) -> None:
    from reporails_cli.core.heal.preservation.fragments import rewrite_cut

    assert rewrite_cut("Run the tests, and then fix every failure.", after) == "step"
    assert rewrite_cut("Run the tests, then fix every failure.", after) == "step"


_PLANS = (
    "- Hand product-direction and build-work to the `reviewer` for filing; one owner keeps the queue coherent. "
    "*Do not file plans directly into another team's surfaces, bypassing the `reviewer`.*\n"
)


_CONVENTIONS = (
    "Author `Python` under `pkg/` against `ruff`.\n"
    "Author `Bash` hooks against `shellcheck`.\n"
    "Author instruction surfaces (`CLAUDE.md`, `.claude/agents/`) per the style guide.\n"
    "*Never edit linked copies.*\n"
    "*Edit at canonical paths only.*\n"
)


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_rule_whose_verb_had_no_object_given_a_list_of_objects_narrows(tmp_path) -> None:
    """The rule covered every edit the section names; two of its kinds read as all it covers."""
    after = _CONVENTIONS.replace("*Edit at", "*Edit instruction surfaces and hook scripts at")
    result = _compare_edit(tmp_path, _CONVENTIONS, after)
    assert result["narrowed_instructions"]
    assert result["ok"] is False


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_rule_whose_verb_had_no_object_given_one_kind_its_section_names_narrows(tmp_path) -> None:
    """The section's other lines name several kinds the rule covered; one of them reads as all it covers."""
    after = _CONVENTIONS.replace("*Edit at", "*Edit instruction surfaces at")
    result = _compare_edit(tmp_path, _CONVENTIONS, after)
    assert result["narrowed_instructions"]
    assert result["ok"] is False


_GROUND = "\n\nThe `X` and `Y` names exist. Production builds and real stores exist.\n"


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_kind_named_only_in_another_section_of_the_same_heading_is_not_a_narrowing(tmp_path) -> None:
    before = (
        "## Hooks\n\n### Rules\n\nKeep hook scripts small.\n\n## Code\n\n### Rules\n\nEdit at canonical paths only.\n"
    )
    after = before.replace("Edit at", "Edit hook scripts at")
    result = _compare_edit(tmp_path, before + _GROUND, after + _GROUND)
    assert result["narrowed_instructions"] == []
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
@pytest.mark.parametrize(
    ("before", "after"),
    [
        (
            "## Tasks\n\nRun `pytest` against Python modules.\n\nRun `shellcheck` against shell scripts.\n\n"
            "Run at night only.\n",
            "## Tasks\n\nRun `pytest` against Python modules.\n\nRun `shellcheck` against shell scripts.\n\n"
            "Run shell scripts at night only.\n",
        ),
        (
            "## Tasks\n\nLint Python modules, shell scripts, or Dockerfiles.\n\nRun at night only.\n",
            "## Tasks\n\nLint Python modules, shell scripts, or Dockerfiles.\n\nRun shell scripts at night only.\n",
        ),
    ],
)
def test_a_kind_named_beside_others_in_its_section_narrows(tmp_path, before, after) -> None:
    result = _compare_edit(tmp_path, before + _GROUND, after + _GROUND)
    assert result["narrowed_instructions"]
    assert result["ok"] is False


_G = "\n\nThe `X` and `Y` names exist. Production builds and real stores exist.\n"


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_kind_listed_under_another_section_does_not_narrow_a_line_of_this_one(tmp_path) -> None:
    before = "## Hooks\n\nAuthor hooks, scripts, or plans with care.\n\n## Code\n\nEdit at canonical paths only.\n"
    after = before.replace("Edit at", "Edit hooks at")
    result = _compare_edit(tmp_path, before + _G, after + _G)
    assert result["narrowed_instructions"] == []


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_an_and_that_opens_a_clause_does_not_list_the_word_before_it_as_one_kind_among_others(tmp_path) -> None:
    siblings = "In CI, lint the docs.\n\nBuild docs and push.\n\n"
    before = f"## Rules\n\n{siblings}Run at night only.\n"
    after = f"## Rules\n\n{siblings}Run docs at night only.\n"
    result = _compare_edit(tmp_path, before, after)
    assert result["narrowed_instructions"] == []
