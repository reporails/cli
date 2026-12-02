"""Tests for the classification engine — content format detection and file matching."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch, FileTypeDeclaration

# ═══════════════════════════════════════════════════════════════════════
# detect_content_format — individual format detection
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# classify_files — content_format auto-detection for freeform files
# ═══════════════════════════════════════════════════════════════════════


class TestClassifyFilesContentFormat:
    """Tests for content_format auto-detection in classify_files()."""

    def _freeform_type(self) -> FileTypeDeclaration:
        return FileTypeDeclaration(
            name="main",
            patterns=("CLAUDE.md",),
            properties={"format": "freeform", "scope": "project"},
        )

    def _schema_type(self) -> FileTypeDeclaration:
        return FileTypeDeclaration(
            name="config",
            patterns=("settings.json",),
            properties={"format": "schema"},
        )


# ═══════════════════════════════════════════════════════════════════════
# classify_files — subagent / plugin match-type aliases
# ═══════════════════════════════════════════════════════════════════════


class TestOneFileTypeVocabulary:
    """A classified file's type is its agent config's file-type key, and rules match on that
    key. A rule that reads markdown also names `format: [frontmatter, freeform]`, so an agent
    whose surface of the same type is not markdown (Codex's TOML `agents`, its Starlark
    `rules`) is never checked by it.
    """

    _MARKDOWN = FileMatch(type="agents", format=["frontmatter", "freeform"])

    def _decl(self, name: str, pattern: str, fmt: object) -> FileTypeDeclaration:
        return FileTypeDeclaration(name=name, patterns=(pattern,), properties={"scope": "global", "format": fmt})


class TestClassifyFilesFileScanRoot:
    """Regression: a file passed as scan_root must classify like its parent dir.

    `ails check ./CLAUDE.md` routes the file path down as scan_root. Before
    the normalization fix, `file_path.relative_to(scan_root)` raised on the
    file-equals-scan_root case, the absolute-path fallback never matched the
    `**/CLAUDE.md` glob, and the file got no file_type — so a single-file
    scan returned zero findings.
    """

    def _main_type(self) -> FileTypeDeclaration:
        return FileTypeDeclaration(
            name="main",
            patterns=("**/CLAUDE.md",),
            properties={"format": "freeform", "scope": "project"},
        )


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
