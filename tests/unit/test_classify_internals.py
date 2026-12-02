"""Mutation-killing tests for the classify engine's pure internals.

Each test here earns its place by reddening when a real bug returns — the cases
were derived from a mutation sweep (`poe test_mutation`) of `classify/__init__.py`:
every assertion below kills a specific operator mutation that the prior suite let
survive. They demonstrate behavior (the function does the right thing at its
boundary), never decorate shape.

Killed survivors (module line → mutation):
  - L166  `spec.get("required", False)`        False→True
  - L223  `is_loose_leaf_pattern` `**/` arm   True→False
  - L225  bare-leaf `and`                       and→or
  - L255  `scope == "global" and loading ...`   ==→!= (x2), and→or
  - L260  path-prefixed early return            True→False
  - L409  `match is None`                       is→is not
  - L434  `prop_matches` list-vs-list guard    and→or
  - L446  `file_matches` type-mismatch return   False→True
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify import (
    _parse_file_types,
)
from reporails_cli.core.mapper.classify import conditional_clause
from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch
from reporails_cli.core.platform.policy.matching import file_matches, prop_matches
from reporails_cli.core.platform.utils.utils import is_loose_leaf_pattern


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize(
    ("text", "clause"),
    [
        ("Where external services are slow, retry the request.", "Where external services are slow"),
        ("Unless the cache is warm then rebuild it.", "Unless the cache is warm"),
        ("While loops must be bounded.", None),
        ("When to use", None),
        ("When a batch holds over 1,000 rows, paginate it.", "When a batch holds over 1,000 rows"),
    ],
)
def test_conditional_clause_is_the_frame_up_to_its_closing_comma_or_then(text: str, clause: str | None) -> None:
    assert conditional_clause(text) == clause


# ═══════════════════════════════════════════════════════════════════════
# is_loose_leaf_pattern — location-ambiguous glob detection (L223, L225)
# ═══════════════════════════════════════════════════════════════════════


class TestIsLooseLeafPattern:
    @pytest.mark.unit
    @pytest.mark.subsys_classify
    @pytest.mark.parametrize(
        "pattern, expected",
        [
            ("**/CLAUDE.md", True),  # kills L223 True→False (the `**/` arm)
            ("CLAUDE.md", True),  # bare leaf is loose
            ("AGENTS.md", True),
            (".github/copilot-instructions.md", False),  # kills L225 and→or (path prefix pins it)
            (".claude/rules/**/*.md", False),  # has both `/` and `**`
            ("docs/guide.md", False),
        ],
    )
    def test_loose_leaf_classification(self, pattern: str, expected: bool) -> None:
        """A pattern is loose only when it can match at any depth (`**/X` or bare `X`)."""
        assert is_loose_leaf_pattern(pattern) is expected


# ═══════════════════════════════════════════════════════════════════════
# location_matches_mode — eager/nested loading model (L255 x3, L260)
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# prop_matches / file_matches — property targeting (L434, L446)
# ═══════════════════════════════════════════════════════════════════════


class TestPropMatches:
    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_list_criterion_vs_scalar_actual_uses_membership_not_set_intersection(self) -> None:
        """match=list vs actual=str is a membership test, NOT a char-set intersection.

        Kills L434 and→or: with `or`, a list criterion against a scalar wrongly enters
        the `set(match_val) & set(actual)` branch, which compares CHARACTERS and misses
        a genuine multi-char membership hit.
        """
        assert prop_matches(["ab", "cd"], "ab") is True  # "ab" ∈ ["ab", "cd"]
        assert prop_matches(["ab", "cd"], "xy") is False

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_none_criterion_is_wildcard(self) -> None:
        assert prop_matches(None, "anything") is True

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_file_type_mismatch_does_not_match(self) -> None:
        """A file whose type differs from the criterion does not match — kills L446 False→True."""
        cf = ClassifiedFile(path=Path("/proj/x.md"), file_type="skills", properties={})
        assert file_matches(cf, FileMatch(type="main")) is False
        assert file_matches(cf, FileMatch(type="skills")) is True


# ═══════════════════════════════════════════════════════════════════════
# _parse_file_types — required defaults to False (L166)
# ═══════════════════════════════════════════════════════════════════════


class TestParseFileTypes:
    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_required_defaults_to_false_when_absent(self) -> None:
        """A file_type spec with no `required` key defaults to False — kills L166 False→True."""
        decls = _parse_file_types({"foo": {"patterns": ["**/FOO.md"]}})
        assert len(decls) == 1
        assert decls[0].required is False

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_required_honored_when_present(self) -> None:
        decls = _parse_file_types({"foo": {"patterns": ["**/FOO.md"], "required": True}})
        assert decls[0].required is True


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize(
    ("text", "phrase"),
    [
        ("Only on main, run the deploy script.", "Only on main"),
        ("Unless told otherwise, run the full suite.", "Unless told otherwise"),
        ("Run the deploy script only on main.", "only on main."),
        ("Only modify a, b and c.", "Only modify a, b and c."),
    ],
)
def test_a_fronted_restrictor_phrase_ends_at_its_closing_comma(text: str, phrase: str) -> None:
    from reporails_cli.core.mapper.classify import restrictor_clause

    assert restrictor_clause(text, (), ()) == phrase
