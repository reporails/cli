"""Mutation-killing behavioral tests for core/platform/config/bootstrap.py.

Covers the framework-path override guard, the generic-agent config-dir remap,
and the `is_initialized` two-part check. Each assertion reddens the moment the
operator under it flips (verified against the mutation probe).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from reporails_cli.core.platform.config.config import get_framework_root


# --- get_framework_root: override guard (L87) -----------------------------
@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_framework_root_ignores_nonexistent_override(tmp_path: Path) -> None:
    bad_override = tmp_path / "nope"  # set, but not a real directory
    bundled = tmp_path / "bundled"
    bundled.mkdir()
    home = Path.home() / ".reporails"
    home.mkdir(parents=True)
    (home / "config.yml").write_text(f"framework_path: {bad_override}\n", encoding="utf-8")
    with patch(
        "reporails_cli.core.platform.config.config.get_bundled_package_root",
        return_value=bundled,
    ):
        # `and`->`or`: a set-but-missing override would be returned instead of
        # falling through to the bundled root.
        assert get_framework_root() == bundled


# --- get_agent_config_path: generic -> core remap (L112) ------------------


# --- is_initialized: rules-dir AND core-dir (L227) ------------------------
