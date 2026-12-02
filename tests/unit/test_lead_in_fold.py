"""An instruction and the list of things it introduces are one instruction.

`Audit these surfaces:` followed by a list of files is one instruction whose object is the list: the
lead-in is not a four-word instruction and the items are not context around it. The items stay lines
of their file, so what is checked line by line (a code name without backticks) is still reported where
it stands. A list that gives commands is left alone: each command is an instruction of its own.
"""

from __future__ import annotations



from reporails_cli.core.platform.dto.ruleset import Atom

_CHARGE = {1: "DIRECTIVE", -1: "CONSTRAINT", 0: "NEUTRAL"}


def _atom(
    line: int,
    text: str,
    cv: int = 0,
    *,
    fmt: str = "list",
    depth: int = 1,
    named: tuple[str, ...] = (),
    unformatted: tuple[str, ...] = (),
    lead_in: bool = False,
) -> Atom:
    atom = Atom(
        line=line,
        text=text,
        kind="excitation",
        charge=_CHARGE[cv],
        charge_value=cv,
        modality="imperative" if cv else "none",
        specificity="named" if named else "abstract",
        plain_text=text.strip("*"),
        format=fmt,
        list_depth=depth if fmt in ("list", "numbered") else 0,
        named_tokens=list(named),
        unformatted_code=list(unformatted),
        token_count=len(text.split()),
        lead_in=lead_in,
    )
    atom.file_path = "a.md"
    return atom


def _state(atoms: list[Atom]) -> list[tuple[int, int, int, str]]:
    return [(a.line, a.charge_value, a.token_count, a.role) for a in atoms]
