"""Tests for the classification engine — content format detection and file matching."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch
from reporails_cli.core.platform.policy.matching import match_files

# ═══════════════════════════════════════════════════════════════════════
# detect_content_format — individual format detection
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# classify_files — content_format auto-detection for freeform files
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# classify_files — subagent / plugin match-type aliases
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# match_files — content_format property matching
# ═══════════════════════════════════════════════════════════════════════


class TestMatchFilesContentFormat:
    """Tests for content_format matching in _file_matches / match_files."""

    def _cf(self, content_format: list[str]) -> ClassifiedFile:
        return ClassifiedFile(
            path=Path("/fake/CLAUDE.md"),
            file_type="main",
            properties={"format": "freeform", "content_format": content_format},
        )

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_content_format_wildcard(self):
        """content_format=None matches everything."""
        files = [self._cf(["prose", "heading"])]
        result = match_files(files, FileMatch(type="main"))
        assert len(result) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_content_format_match_overlap(self):
        """Rule targets code_block, file has code_block among others."""
        files = [self._cf(["code_block", "heading", "prose"])]
        result = match_files(files, FileMatch(type="main", content_format=["code_block"]))
        assert len(result) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_content_format_no_overlap(self):
        """Rule targets data_block, file only has prose + heading."""
        files = [self._cf(["heading", "prose"])]
        result = match_files(files, FileMatch(type="main", content_format=["data_block"]))
        assert len(result) == 0

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_content_format_multi_match(self):
        """Rule targets multiple formats, file has one of them."""
        files = [self._cf(["prose", "list"])]
        result = match_files(
            files,
            FileMatch(type="main", content_format=["code_block", "list"]),
        )
        assert len(result) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_file_without_content_format_no_match(self):
        """File with no content_format property doesn't match explicit criteria."""
        files = [
            ClassifiedFile(
                path=Path("/fake/config.json"),
                file_type="config",
                properties={"format": "schema"},
            )
        ]
        result = match_files(files, FileMatch(type="config", content_format=["prose"]))
        assert len(result) == 0


# ═══════════════════════════════════════════════════════════════════════
# match_files — loading_verb / link_source_type property matching
# (these two MATCH_PROPERTIES were hard-wired
# to None by the rule builder, so a rule targeting them silently matched
# everything, or nothing, depending on which side of the test you asked.)
# ═══════════════════════════════════════════════════════════════════════


class TestMatchFilesLoadingVerbAndLinkSourceType:
    """`loading_verb` / `link_source_type` are the edge-attribution properties
    `core/classify/generic_type.py::make_generic_classified` sets on a link-reached file
    (`generic` / `referenced`). A rule declaring `match: {loading_verb: ...}` must build a
    `FileMatch` that actually carries the value (through `build_rule` -> `_parse_match`, the
    real frontmatter-to-FileMatch path a rule.md goes through) AND `match_files` must then
    filter files by it end to end. Before the fix, `_parse_match` dropped both properties, so
    `rule.match.loading_verb` was always `None` and every file "matched" (a wildcard), no
    matter what the rule author wrote."""

    def _generic(self, *, loading_verb: list[str], link_source_type: list[str]) -> ClassifiedFile:
        return ClassifiedFile(
            path=Path("/fake/docs/arch.md"),
            file_type="generic",
            properties={
                "format": "freeform",
                "loading_verb": loading_verb,
                "link_source_type": link_source_type,
            },
        )

    def _rule_match(self, match_frontmatter: dict[str, object]) -> FileMatch:
        from reporails_cli.core.platform.rules.rule_builder import build_rule, load_checks

        frontmatter = {
            "id": "CORE:S:0999",
            "title": "Probe",
            "category": "structure",
            "type": "deterministic",
            "slug": "probe",
            "match": match_frontmatter,
        }
        rule = build_rule(frontmatter, Path("test.md"), load_checks(frontmatter))
        assert rule.match is not None
        return rule.match

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_loading_verb_from_rule_frontmatter_matches_overlap(self):
        match = self._rule_match({"type": "generic", "loading_verb": ["imported"]})
        files = [self._generic(loading_verb=["imported"], link_source_type=["main"])]
        assert len(match_files(files, match)) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_loading_verb_from_rule_frontmatter_excludes_no_overlap(self):
        match = self._rule_match({"type": "generic", "loading_verb": ["imported"]})
        files = [self._generic(loading_verb=["read"], link_source_type=["main"])]
        assert len(match_files(files, match)) == 0

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_link_source_type_from_rule_frontmatter_matches_overlap(self):
        match = self._rule_match({"type": "generic", "link_source_type": ["skills"]})
        files = [self._generic(loading_verb=["read"], link_source_type=["skills"])]
        assert len(match_files(files, match)) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_link_source_type_from_rule_frontmatter_excludes_no_overlap(self):
        match = self._rule_match({"type": "generic", "link_source_type": ["skills"]})
        files = [self._generic(loading_verb=["read"], link_source_type=["main"])]
        assert len(match_files(files, match)) == 0
