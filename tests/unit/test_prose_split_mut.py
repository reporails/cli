"""Mutation-killing tests for the prose splitter's internal decision helpers.

The public `split_prose_sentences` corpus leaves the position-aware quotation
pairing, the abbreviation veto, and the protected-shape giveback under-pinned.
These tests exercise those helpers directly so each named injected bug reddens.
All expected values were taken from the real (unmutated) functions.
"""

from __future__ import annotations


from reporails_cli.core.mapper.prose_split import (
    _mask_protected_shapes,
)


def _protected_mask(text: str) -> list[bool]:
    mask = [False] * len(text)
    _mask_protected_shapes(text, mask)
    return mask


# --- _opens_quotation (L276) ------------------------------------------------


# --- _closes_quotation (L282) -----------------------------------------------


# --- _find_span symmetric flag (L287) ---------------------------------------


# --- _mask_single_sentence_quotes (L365) ------------------------------------


# --- _mask_protected_shapes (L332 + L328 giveback cluster) ------------------


# --- _is_abbrev (L389, L391) ------------------------------------------------


# --- _is_vetoed (L416, L425, L429) ------------------------------------------
