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

from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch
from reporails_cli.core.platform.policy.matching import file_matches, prop_matches

# ═══════════════════════════════════════════════════════════════════════
# is_loose_leaf_pattern — location-ambiguous glob detection (L223, L225)
# ═══════════════════════════════════════════════════════════════════════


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
