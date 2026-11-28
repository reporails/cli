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
    location_matches_mode,
)
from reporails_cli.core.mapper.classify import conditional_clause
from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch, FileTypeDeclaration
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


class TestLocationMatchesMode:
    @staticmethod
    def _ft(scope: str, loading: str) -> FileTypeDeclaration:
        return FileTypeDeclaration(
            name="main",
            patterns=("**/CLAUDE.md",),
            properties={"scope": scope, "loading": loading},
        )

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_global_session_start_loose_requires_ancestor_chain(self) -> None:
        """A global session_start file on a loose pattern matches only inside the chain."""
        root = Path("/proj")
        ft = self._ft("global", "session_start")
        # In-chain (file at root) → matches.
        assert location_matches_mode(root / "CLAUDE.md", ft.properties, {root}, "**/CLAUDE.md") is True
        # Out-of-chain (file in a descendant subdir) → does NOT match — kills L255 ==→!= (both).
        assert location_matches_mode(root / "sub" / "CLAUDE.md", ft.properties, {root}, "**/CLAUDE.md") is False

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_global_but_not_session_start_ignores_chain(self) -> None:
        """`and` — a global file that is NOT session_start skips the ancestor-chain gate.

        Kills L255 and→or: with `or`, this on-demand global would wrongly be gated to
        the chain and fail out-of-chain; correct behavior returns True anywhere.
        """
        ft = self._ft("global", "on_demand")
        root = Path("/proj")
        assert location_matches_mode(root / "sub" / "CLAUDE.md", ft.properties, {root}, "**/CLAUDE.md") is True

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_global_session_start_path_prefixed_skips_chain(self) -> None:
        """A path-prefixed pattern already pins location → matches regardless of chain.

        Kills L260 True→False (the early return for the non-loose pattern branch).
        """
        ft = self._ft("global", "session_start")
        root = Path("/proj")
        assert (
            location_matches_mode(
                root / "sub" / ".github" / "copilot-instructions.md",
                ft.properties,
                {root},
                ".github/copilot-instructions.md",
            )
            is True
        )

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_nested_scope_matches_only_outside_chain(self) -> None:
        """A nested file matches descendants (outside the chain), not files at cwd."""
        ft = FileTypeDeclaration(
            name="nested_context",
            patterns=("**/CLAUDE.md",),
            properties={"scope": "nested"},
        )
        root = Path("/proj")
        assert location_matches_mode(root / "sub" / "CLAUDE.md", ft.properties, {root}, "**/CLAUDE.md") is True
        assert location_matches_mode(root / "CLAUDE.md", ft.properties, {root}, "**/CLAUDE.md") is False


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
def test_the_verb_noun_determiners_extend_the_public_determiner_list() -> None:
    from reporails_cli.core.mapper import classify, classify_lexicon, classify_phases

    assert not hasattr(classify, "_DETERMINERS")
    assert classify_lexicon.DETERMINERS < classify_phases._VERB_NOUN_DETERMINERS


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
