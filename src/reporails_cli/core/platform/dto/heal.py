"""Shapes of a heal run: the fixes it writes, the preservation baseline and the checks' pairs."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.mapping import LineSpans
from reporails_cli.core.platform.dto.ruleset import Atom, AtomFormat, AtomSlots, Modality
from reporails_cli.core.platform.dto.structure import DocumentStructure


class HealOutcome(NamedTuple):
    """One file's heal: what was written (`None` when nothing could be), why nothing was, and the project root."""

    written: KeyedResult | None
    withheld: str
    scan_root: Path


@dataclass(frozen=True)
class WriteScope:
    """Where a keyed heal may write: the files it may touch (`None` for every mapped file) and, by resolved path,
    the lines an `ails-disable-line` directive leaves alone."""

    allowed_files: Collection[Path] | None
    suppressed: Mapping[Path, set[int]] | None


@dataclass(frozen=True)
class Suggestion:
    """A missing section a file's finding points at — not written."""

    rule_id: str
    file_path: str
    section: str
    description: str


@dataclass
class KeyedResult:
    """What a keyed heal pass did: fixes written, places left to a decision, files put back."""

    fixes: list[JsonObject] = field(default_factory=list)
    decisions: list[JsonObject] = field(default_factory=list)
    put_back: list[JsonObject] = field(default_factory=list)


@dataclass(frozen=True)
class MechanicalFix:
    """Outcome of a mechanical fix applied to raw file content."""

    line: int
    before: str
    after: str


@dataclass(frozen=True)
class Prose:
    """A file's lines with the places the markdown parse reads as plain paragraphs and as code."""

    lines: list[str]
    paragraphs: list[tuple[int, int]]
    spans: list[LineSpans]

    def bounds(self, idx: int) -> tuple[int, int] | None:
        """First and last line of the plain paragraph holding line `idx`, or None when it is not one."""
        return next(((lo, hi) for lo, hi in self.paragraphs if lo <= idx <= hi), None)


class Located(NamedTuple):
    """A paragraph flattened to one string, the (line, column) of each character and the
    [start, end) of the atom's sentence in it."""

    flat: str
    where: list[tuple[int, int]]
    start: int
    end: int


@dataclass(frozen=True)
class SnapshotAtom:
    """One snapshotted atom — the fields the compare needs, nothing more."""

    line: int
    text: str
    charge_value: int
    named_tokens: tuple[str, ...]
    format: AtomFormat
    embedding_int8: tuple[int, ...] | None
    heading_context: str = ""
    scope_conditional: bool = False
    negative_heading: bool = False
    plain_text: str = ""
    modality: Modality = "none"
    slots: AtomSlots | None = None

    @property
    def heading(self) -> bool:
        """Whether the atom is a heading."""
        return self.format == "heading"


@dataclass(frozen=True)
class Snapshot:
    """A file's preservation baseline, taken before a rewrite."""

    file_path: str
    text: str
    atoms: tuple[SnapshotAtom, ...]
    score: float | None
    structure: DocumentStructure
    imports: tuple[str, ...]
    relation_lines: frozenset[int] = field(default_factory=frozenset)
    list_objects: tuple[SnapshotAtom, ...] = ()


@dataclass(frozen=True)
class Pair:
    """A matched instruction: the original atom and its rewrite, each with the sentence it sits in,
    and the lowered words, in order, of the uncharged atoms that continue the rewrite when it is a
    prohibition (`continued`: those that follow it on its line before the next charged atom)."""

    old: SnapshotAtom
    new: Atom
    old_sentence: str
    new_sentence: str
    continued: tuple[str, ...] = ()

    def entry(self) -> JsonObject:
        """The pair as a report entry: each side's line and sentence."""
        return {
            "line": self.old.line,
            "text": self.old_sentence,
            "new_line": self.new.line,
            "new_text": self.new_sentence,
        }


@dataclass(frozen=True)
class HealedFile:
    """What a heal-kept file looked like in the whole-project run that followed: its score (`None` when
    unscored), how many findings each rule had, and when."""

    score: float | None
    rules: dict[str, int]
    healed_at: str


@dataclass(frozen=True)
class HealRegression:
    """A healed file that has slipped since: the score it had and has now (each `None` when the score did
    not fall), and each rule whose findings came back, with the increase."""

    file: str
    score_before: float | None
    score_after: float | None
    rules: dict[str, int]
