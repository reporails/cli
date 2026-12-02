"""Hedge phrases (`where possible`, `It's best (not) to`) and noun-initial declaratives.

- An instruction carrying `where possible`, `if possible`, `when possible` or `whenever possible`
  reads hedged; `as soon as possible` is urgency and does not.
- `It's best to <verb> …` is a hedged directive, `It's best not to <verb> …` a hedged constraint.
- A line that opens with a word that can also be a verb but starts the subject of a later verb
  (`Build artifacts live under dist/`) is a statement, not an instruction.
"""

from __future__ import annotations


from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(text: str, cv: int, modality: str = "imperative") -> Atom:
    charge = {-1: "CONSTRAINT", 0: "NEUTRAL", 1: "DIRECTIVE"}[cv]
    return Atom(
        line=1,
        text=text,
        kind="excitation",
        charge=charge,
        charge_value=cv,
        modality=modality if cv else "none",
        specificity="abstract",
        plain_text=text,
        format="prose",
    )
