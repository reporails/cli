"""A stand-in `RulesetMap` over atom doubles: it carries the by-file grouping `atoms_for_file` reads."""

from __future__ import annotations

from collections.abc import Sequence
from types import SimpleNamespace

from reporails_cli.core.platform.dto.ruleset import RulesetMap


def fake_map(atoms: Sequence[object] = (), files: tuple[object, ...] = ()) -> SimpleNamespace:
    """A map stand-in holding `atoms` and `files`, grouped by file the way a `RulesetMap` groups its atoms."""
    stand_in = SimpleNamespace(atoms=tuple(atoms), files=files)
    stand_in.atoms_by_file = RulesetMap.atoms_by_file.func(stand_in)
    return stand_in
