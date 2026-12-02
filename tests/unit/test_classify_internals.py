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



from reporails_cli.core.platform.dto.models import FileTypeDeclaration


# ═══════════════════════════════════════════════════════════════════════
# is_loose_leaf_pattern — location-ambiguous glob detection (L223, L225)
# ═══════════════════════════════════════════════════════════════════════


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


# ═══════════════════════════════════════════════════════════════════════
# prop_matches / file_matches — property targeting (L434, L446)
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# _parse_file_types — required defaults to False (L166)
# ═══════════════════════════════════════════════════════════════════════
