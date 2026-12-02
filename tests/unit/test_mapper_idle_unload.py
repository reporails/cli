"""Idle model-release behavior for the mapper daemon and MCP server (fix A)."""

from __future__ import annotations

import pytest

from tests.fake_models import fresh_models


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_unload_resets_loaded_model() -> None:
    # unload() must drop the resident ONNX embedder so its memory is reclaimed;
    # the next `.st` access reloads. Idempotent — safe to call when nothing is loaded.
    models = fresh_models()
    models._st = object()  # stand in for a loaded embedder
    models.unload()
    assert models._st is None
    models.unload()  # no-op when already unloaded
    assert models._st is None
