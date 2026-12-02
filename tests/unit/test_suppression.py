"""Tests for core/lint/suppression.py — inline per-line finding suppression."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import LocalFinding
from reporails_cli.core.platform.runtime.merger import merge_results


@pytest.fixture
def project(tmp_path: Path) -> Path:
    # Line 2: directive for CORE:C:0049. Line 4: same rule, no directive.
    (tmp_path / "CLAUDE.md").write_text(
        "# Title\nDescribe behavior.  <!-- ails-disable-line CORE:C:0049 -->\nspacer\nAnother ambiguous instruction.\n",
        encoding="utf-8",
    )
    return tmp_path


def _result(project: Path):
    findings = [
        LocalFinding("CLAUDE.md", 2, "warning", "CORE:C:0049", "ambiguous", source="client_check"),
        LocalFinding("CLAUDE.md", 4, "warning", "CORE:C:0049", "ambiguous", source="client_check"),
    ]
    return merge_results(RunContext(), [], findings, None, project_root=project)
