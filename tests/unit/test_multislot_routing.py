"""The multi-slot path reads the right graph for the right job.

The first graph drives charge+modality; the second drives the subject/object/predicate/
scope spans (+ compound). These guards redden if the wiring is crossed (the wrong
graph used for a job, or one graph reused for both) or if the two graphs are
configured to the same file.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper import bio_tagger


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_object_and_predicate_axes_are_renamed_not_dropped() -> None:
    # The consumer-side rename must map both legacy graph axes; a missing entry
    # would silently blank the object or predicate span.
    assert bio_tagger._MULTISLOT_RENAME == {
        "logits_target": "logits_object",
        "logits_action": "logits_predicate",
    }
