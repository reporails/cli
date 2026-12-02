"""Unit tests for the wire payload module."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.mapper.negative_headings import read_negative_headings
from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.adapters.payload import (
    project_local,
    project_payload,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import LocalEntry
from reporails_cli.core.platform.dto.ruleset import (
    Atom,
    FileRecord,
    RulesetMap,
    RulesetSummary,
)
from reporails_cli.core.platform.dto.run import PathAnchors

_ROOT = Path("/tmp/reporails-test-root")
_HOME = Path("/tmp/reporails-test-home")
_ANCHORS = PathAnchors(_ROOT, (_HOME,))


def _atom(idx: int, charge: int = 1, has_emb: bool = True) -> Atom:
    return Atom(
        line=idx,
        text="",
        plain_text="",
        kind="excitation",
        charge="DIRECTIVE" if charge > 0 else "CONSTRAINT" if charge < 0 else "NEUTRAL",
        charge_value=charge,
        modality="imperative",
        specificity="named",
        scope_conditional=False,
        format="prose",
        named_tokens=("foo",) if charge else (),
        italic_tokens=("never",) if charge < 0 else (),
        bold_tokens=(),
        unformatted_code=(),
        position_index=idx % 10,
        token_count=8,
        file_path="CLAUDE.md",
        embedding_int8=tuple(((i + idx) % 256) - 128 for i in range(384)) if has_emb else None,
        heading_context="A" * 200,
        depth=2,
        ambiguous=False,
        embedded_charge_markers=(),
    )


def _ruleset(n_atoms: int = 10, n_files: int = 1) -> RulesetMap:
    files = tuple(
        FileRecord(
            path=f"f{i}/CLAUDE.md",
            content_hash="sha256:" + "a" * 64,
            loading="session_start",
            scope="global",
            agent="claude",
            description="desc",
            description_embedding=tuple((j % 256) - 128 for j in range(384)),
        )
        for i in range(n_files)
    )
    atoms = tuple(_atom(i, (i % 3) - 1) for i in range(n_atoms))
    return RulesetMap(
        schema_version="2",
        embedding_model="test-embedder",
        generated_at="2026-05-06T00:00:00+00:00",
        files=files,
        atoms=atoms,
        summary=RulesetSummary(
            n_atoms=n_atoms,
            n_charged=n_atoms // 2,
            n_neutral=n_atoms // 2,
        ),
    )


class TestNegativeSectionKey:
    """`ns` marks a bare negative heading and the list items directly under one."""

    @staticmethod
    def _projected(*specs: tuple[str, str, str, str]) -> list[dict]:
        rm = _ruleset(0)
        atoms = tuple(
            Atom(
                line=i + 1,
                text=text,
                kind=kind,
                charge="CONSTRAINT",
                charge_value=-1,
                modality="imperative",
                specificity="abstract",
                format=fmt,
                heading_context=ctx,
                file_path="CLAUDE.md",
            )
            for i, (kind, fmt, text, ctx) in enumerate(specs)
        )
        read_negative_headings(list(atoms))
        rm.atoms = atoms
        return project_payload(rm, _ANCHORS)["atoms"]


class TestWirePayloadPrivacy:
    """The frontmatter `description` prose never crosses the wire, and file / local-file
    paths ride relative to the scan root rather than as absolute local filesystem paths
    that disclose the user's directory layout."""

    @pytest.mark.unit
    @pytest.mark.subsys_server
    def test_local_files_are_relative_and_reuse_a_mapped_files_index(self) -> None:
        files = tuple(
            FileRecord(
                path=p,
                content_hash="sha256:" + "a" * 64,
                loading="session_start",
                scope="global",
                agent="claude",
            )
            for p in (
                "/home/user/project/CLAUDE.md",
                "/home/user/project/.claude/agents/foo.md",
            )
        )
        rm = RulesetMap(
            schema_version="2",
            embedding_model="test-embedder",
            generated_at="2026-05-06T00:00:00+00:00",
            files=files,
            atoms=(),
            summary=RulesetSummary(n_atoms=0, n_charged=0, n_neutral=0),
        )
        root = Path("/home/user/project")
        mapped = [fd["path"] for fd in project_payload(rm, PathAnchors(root, (_HOME,)))["files"]]
        local = [
            LocalEntry(
                rule="CORE:G:0005",
                file="/home/user/project/.claude/agents/foo.md",
                line=3,
                severity="error",
            ),
            LocalEntry(
                rule="CORE:S:0030",
                file="/home/user/project/.claude/settings.json",
                line=0,
                severity="warning",
            ),
        ]
        fields = project_local(local, mapped, PathAnchors(root, (_HOME,)))
        # Names an already-mapped file: reuses that file's index rather than a fresh
        # local_files slot — the two must stay one file, not become two.
        assert fields["local"][0]["f"] == 1
        # Names a file outside the mapped set: gets a new slot, sent relative rather
        # than as an absolute local path.
        assert fields["local_files"] == [".claude/settings.json"]
        assert fields["local"][1]["f"] == len(mapped)
        for p in fields["local_files"]:
            assert not p.startswith("/")
            assert not p.startswith("~")


class TestLeadInKey:
    """`li` marks a line ending with a colon that introduces the list, code block or table after it."""

    @staticmethod
    def _projected(markdown: str) -> list[tuple[str, bool]]:
        """Each projected atom's text and whether it carries `li`, for real markdown through the parse."""
        atoms = tokenize(markdown, RunContext().home().cache_dir)
        for a in atoms:
            a.file_path = "CLAUDE.md"
        rm = _ruleset(0)
        rm.atoms = tuple(atoms)
        wire = project_payload(rm, _ANCHORS)["atoms"]
        return [(a.text, bool(w.get("li"))) for a, w in zip(atoms, wire, strict=True)]

    @pytest.mark.unit
    @pytest.mark.subsys_server
    @pytest.mark.parametrize(
        "markdown",
        [
            "Follow these rules:\n\n- alpha rule\n- bravo rule",
            "Follow these rules:\n\n1. alpha rule\n2. bravo rule",
            "Follow these rules:\n- alpha rule\n- bravo rule",
            "Follow these rules:\n\n```\nmake build\n```",
            "Follow these rules:\n\n    make build",
            "Follow these rules:\n\n| Rule | Why |\n| --- | --- |\n| alpha | because |",
            "**Follow these rules:**\n\n- alpha rule\n- bravo rule",
            "1. Create the file:\n\n```\nmake build\n```",
        ],
    )
    def test_a_colon_line_above_a_list_code_block_or_table_carries_li(self, markdown: str) -> None:
        assert self._projected(markdown)[0][1] is True

    @pytest.mark.unit
    @pytest.mark.subsys_server
    @pytest.mark.parametrize(
        "markdown",
        [
            "Follow these rules:\n\nKeep functions short.",
            "Follow these rules\n\n- alpha rule\n- bravo rule",
            "Follow these rules.\n\n- alpha rule\n- bravo rule",
            "# Follow these rules:\n\n- alpha rule\n- bravo rule",
            "Follow these rules:\n\n> a quoted note here",
            "- Follow these rules:\n- Keep functions short.",
            "Follow these rules:\na. alpha rule\nb. bravo rule",
        ],
    )
    def test_a_line_without_a_colon_or_without_a_block_after_it_carries_no_li(self, markdown: str) -> None:
        assert not any(li for _, li in self._projected(markdown))
