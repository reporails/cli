"""A stand-in `RulesetMap` over atom doubles: it carries the by-file grouping `atoms_for_file` reads."""

from __future__ import annotations

from collections.abc import Sequence
from types import SimpleNamespace

from reporails_cli.core.platform.dto.ruleset import group_atoms_by_file


def fake_map(atoms: Sequence[object] = (), files: tuple[object, ...] = ()) -> SimpleNamespace:
    """A map stand-in holding `atoms` and `files`, grouped by file the way a `RulesetMap` groups its atoms."""
    stand_in = SimpleNamespace(atoms=tuple(atoms), files=files)
    stand_in.atoms_by_file = group_atoms_by_file(stand_in.atoms)
    return stand_in
