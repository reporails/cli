"""The notice for a named file no agent loads claims a score only when the run can score it."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.check_notices import _emit_unlisted_files

pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify]


def _notice(capsys: pytest.CaptureFixture[str], files: list[Path], root: Path) -> str:
    _emit_unlisted_files(RunContext(), files, root, root, "json", agent="claude")
    return capsys.readouterr().err.strip()
