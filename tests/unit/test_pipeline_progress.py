"""Progress-emission SEAM for the mapper's per-harness-element counter.

`_classify_all_files` emits `Mapping <element>: <i>/<n>` as it walks the file set,
so a caller's spinner advances through the map instead of parking on one label.
These stub the heavy per-file classify calls and assert the emitted counter
strings — they redden if the denominator, the per-element index, the element
coarsening, or the None-guard breaks.
"""

from __future__ import annotations


import pytest

from reporails_cli.core.mapper import pipeline


def _stub_classify(monkeypatch: pytest.MonkeyPatch) -> None:
    # Neuter the heavy per-file work; we are exercising only the progress counter.
    monkeypatch.setattr(
        pipeline, "_detect_file_activation", lambda *a, **k: ("always", "", (), "generic", "generic", "always")
    )
    monkeypatch.setattr(pipeline, "_classify_file", lambda *a, **k: "sha256:x")
