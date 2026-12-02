"""The code spans and links of one inline text are read from the markdown parse, in one place."""


from reporails_cli.core.mapper.md_parser import (
    emphasis_runs,
)
from reporails_cli.core.platform.dto.ruleset import Atom


def _neutral(text: str) -> Atom:
    return Atom(
        line=1, text=text, kind="excitation", charge="NEUTRAL", charge_value=0, modality="none", specificity="abstract"
    )


def _runs(text: str) -> list[tuple[str, str, bool]]:
    """Each emphasis run of `text` as (its source, what it wraps, whether it is bold)."""
    return [(text[r.start : r.end], text[r.content_start : r.content_end], r.strong) for r in emphasis_runs(text)]
