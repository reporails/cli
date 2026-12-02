"""Config resolution — `~/.reporails/config.yml` ↘ `.ails/config.yml` merge.

`GlobalConfig` was a 4-field schema (`framework_path`,
`auto_update_check`, `default_agent`, `tier`). Fields like
`disabled_rules` and `exclude_dirs` in `~/.reporails/config.yml` were
silently dropped at parse time, so global defaults had no effect.

The fix:
 1. Extend `GlobalConfig` with project-parity fields.
 2. Read each new field in `get_global_config()`.
 3. Merge globals under per-project values in `get_project_config()`:
    list fields extend, dict fields deep-merge under, project values win.
"""

from __future__ import annotations

from pathlib import Path

import pytest


def _patch_reporails_home(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    """Redirect `~/.reporails` lookups in the loader to `home`."""
    monkeypatch.setattr(
        "reporails_cli.core.platform.config.bootstrap.REPORAILS_HOME",
        home,
    )
