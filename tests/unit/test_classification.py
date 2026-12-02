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
