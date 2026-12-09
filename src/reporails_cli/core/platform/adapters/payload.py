"""Compact projection of a RulesetMap for HTTP transport.

The body starts with a single version byte and packs binary fields as raw
bytes via msgpack ``bin``.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from typing import TYPE_CHECKING

import msgpack

from reporails_cli.core.platform.contract.json_value import WireObject, WireValue
from reporails_cli.core.platform.dto.models import LocalEntry
from reporails_cli.core.platform.dto.ruleset import (
    LIST_OBJECT_ROLE,
    Atom,
    AtomFormat,
    AtomSlots,
    Charge,
    Modality,
    Specificity,
    file_record_scalars,
    int8_bytes,
)
from reporails_cli.core.platform.utils.utils import path_key

if TYPE_CHECKING:
    from reporails_cli.core.platform.dto.ruleset import RulesetMap
    from reporails_cli.core.platform.dto.run import PathAnchors

logger = logging.getLogger(__name__)

WIRE_SCHEMA_VERSION = 5

# Encoding tables — map semantic names to wire-format short codes.
_CHARGE_ENC: dict[Charge, int] = {"CONSTRAINT": 0, "DIRECTIVE": 1, "IMPERATIVE": 2, "NEUTRAL": 3, "AMBIGUOUS": 4}
_MODALITY_ENC: dict[Modality, int] = {"imperative": 0, "direct": 1, "absolute": 2, "hedged": 3, "none": 4}
_SPECIFICITY_ENC: dict[Specificity, int] = {"named": 0, "abstract": 1}
_FORMAT_ENC: dict[AtomFormat, int] = {
    "prose": 0,
    "heading": 1,
    "list": 2,
    "numbered": 3,
    "table": 4,
    "blockquote": 5,
    "code_block": 6,
    "data_block": 7,
}
_KIND_ENC = {"heading": 0, "excitation": 1}

# A file record carries at most this many activation patterns; the rest are dropped.
MAX_FILE_GLOBS = 50


def _project_soas_span(slots: AtomSlots) -> WireObject | None:
    """Project ``AtomSlots``' coordinate half to the frozen ``so`` wire block.

    Coordinates + per-span confidences only — never slot text.
    Returns ``None`` when every span offset is absent, so the caller omits the
    key entirely rather than emit an all-null block.
    """
    spans = (slots.subject_span, slots.predicate_span, slots.object_span, slots.scope_span)
    if all(s is None for s in spans):
        return None
    return {
        "su": [*slots.subject_span] if slots.subject_span is not None else None,
        "pr": [*slots.predicate_span] if slots.predicate_span is not None else None,
        "ob": [*slots.object_span] if slots.object_span is not None else None,
        "scp": [*slots.scope_span] if slots.scope_span is not None else None,
        "sconf": slots.subject_conf,
        "pconf": slots.predicate_conf,
        "oconf": slots.object_conf,
        "scconf": slots.scope_conf,
    }


def _project_atom(a: Atom, file_idx: dict[str, int]) -> WireObject:
    """Project a single Atom to its wire shape."""
    d: WireObject = {
        "line": a.line,
        "t": _KIND_ENC.get(a.kind, 1),
        "c": _CHARGE_ENC.get(a.charge, 3),
        "cv": a.charge_value,
        "m": _MODALITY_ENC.get(a.modality, 4),
        "s": _SPECIFICITY_ENC.get(a.specificity, 1),
        "sc": a.scope_conditional,
        "f": _FORMAT_ENC.get(a.format, 0),
        "pi": a.position_index,
        "tc": a.token_count,
        "fi": file_idx.get(a.file_path, -1),
        "nb": len(a.named_tokens) if a.named_tokens else 0,
        "ib": len(a.italic_tokens) if a.italic_tokens else 0,
        "bb": len(a.bold_tokens) if a.bold_tokens else 0,
        "ub": len(a.unformatted_code) if a.unformatted_code else 0,
    }
    if a.embedding_int8:
        d["e"] = int8_bytes(a.embedding_int8)
    if a.depth is not None:
        d["d"] = a.depth
    if a.ambiguous:
        d["a"] = True
    if a.negative_heading or a.in_negative_section:
        d["ns"] = True  # a bare negative heading, or a list item directly under one
    if a.lead_in:
        d["li"] = True  # a line ending with a colon that introduces the list, code block or table after it
    if a.embedded_charge_markers:
        d["ecm"] = [*a.embedded_charge_markers]
    if a.slots is not None:
        so = _project_soas_span(a.slots)
        if so is not None:
            d["so"] = so
    return d


def _project_files(ruleset_map: RulesetMap, anchors: PathAnchors) -> list[WireObject]:
    """Project file records to the wire shape — path relative to the scan root, never the frontmatter
    `description` prose (only its embedding, `de`, is projected)."""
    out: list[WireObject] = []
    for f in ruleset_map.files:
        fd: WireObject = {
            "path": path_key(f.path, anchors),
            **file_record_scalars(f),
        }
        if f.co_load:
            fd["co_load"] = f.co_load
        if f.skill:
            fd["skill"] = path_key(f.skill, anchors)
        if f.activation:
            fd["act"] = f.activation
        if f.reach:
            fd["reach"] = [path_key(r, anchors) for r in f.reach]
        if f.globs:
            fd["globs"] = [*f.globs[:MAX_FILE_GLOBS]]
        if f.description_embedding:
            fd["de"] = int8_bytes(f.description_embedding)
        out.append(fd)
    return out


def project_payload(ruleset_map: RulesetMap, anchors: PathAnchors) -> WireObject:
    """Build the payload dict (pre-encoding). The root of `anchors` is the scan root every wire path
    rides relative to — the same root the rest of the run resolves local paths against.
    Required: there is no current-directory fallback, so a payload can never silently
    ride relative to wherever the process happens to be running from."""
    file_idx = {f.path: i for i, f in enumerate(ruleset_map.files)}
    return {
        "schema_version": str(WIRE_SCHEMA_VERSION),
        "embedding_model": ruleset_map.embedding_model,
        "generated_at": ruleset_map.generated_at,
        "files": [*_project_files(ruleset_map, anchors)],
        # A list item read as its instruction's object is part of that instruction, not an atom of its own.
        "atoms": [_project_atom(a, file_idx) for a in ruleset_map.atoms if a.role != LIST_OBJECT_ROLE],
    }


def mapped_paths(payload: WireObject) -> list[str]:
    """The wire paths of the payload's file records, in order."""
    files = payload.get("files")
    paths = [f.get("path") for f in files if isinstance(f, dict)] if isinstance(files, list) else []
    return [p for p in paths if isinstance(p, str)]


def _path_key(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


# At most this many local entries are sent per request.
_MAX_LOCAL_ENTRIES = 10_000


def _within_bound(local: Sequence[LocalEntry]) -> list[LocalEntry]:
    """The entries to send: all of them, or — past the bound — every error entry first, then the
    others in order, up to the bound. The findings are still reported either way."""
    if len(local) <= _MAX_LOCAL_ENTRIES:
        return list(local)
    logger.warning("%d local findings exceed the request bound; sending %d", len(local), _MAX_LOCAL_ENTRIES)
    errors = [e for e in local if e.severity == "error"]
    others = [e for e in local if e.severity != "error"]
    return (errors + others)[:_MAX_LOCAL_ENTRIES]


def project_local(local: Sequence[LocalEntry], mapped: list[str], anchors: PathAnchors) -> WireObject:
    """The request's `local` entries, and the `local_files` they name beyond the mapped files with
    each one's type in `local_types`. `local_files` rides root-relative too, via the exact same
    `path_key` rule `mapped` was built from — a local entry's absolute file matches a mapped
    file by exact string equality on that shared wire form, never by a path-suffix guess (a
    suffix match attributes `tests/CLAUDE.md` to a mapped root `CLAUDE.md`, since `tests/CLAUDE.md`
    ends with `/CLAUDE.md` too).

    Each entry's `f` indexes the mapped files first, then `local_files`. `anchors` is required, like
    `project_payload`'s — the caller always has the real one.
    """
    local = _within_bound(local)
    mapped_index = {m: i for i, m in enumerate(mapped)}
    resolved: dict[str, int] = {}
    extra: list[str] = []
    extra_types: list[str] = []
    entries: list[WireValue] = []
    for e in local:
        key = _path_key(e.file)
        if key not in resolved:
            wire = path_key(e.file, anchors)
            i = mapped_index.get(wire)
            if i is not None:
                resolved[key] = i
            else:
                resolved[key] = len(mapped) + len(extra)
                extra.append(wire)
                extra_types.append(e.type)
        entries.append({"r": e.rule, "f": resolved[key], "l": e.line, "s": e.severity, "k": e.check})
    fields: WireObject = {"local": entries}
    if extra:
        fields["local_files"] = [*extra]
        fields["local_types"] = [*extra_types]
    return fields


def encode_msgpack(payload: WireObject) -> bytes:
    """Encode the payload as msgpack with a leading version byte."""
    encoded = msgpack.packb(payload, use_bin_type=True)
    if not isinstance(encoded, bytes):
        raise RuntimeError(f"msgpack.packb returned {type(encoded).__name__}, expected bytes")
    return bytes([WIRE_SCHEMA_VERSION]) + encoded
