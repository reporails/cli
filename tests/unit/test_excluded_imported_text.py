"""Text imported from a file the run left out still counts; the Excluded line, JSON and MCP view say so."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import AssembleInputs
from reporails_cli.core.platform.dto.platform import CombinedResult, Omissions
from reporails_cli.formatters import json as json_formatter

CLAUSE = "imported text in checked files still counts"


def _inputs(root: Path, imported_from: str | None) -> AssembleInputs:
    atom = SimpleNamespace(file_path=str(root / "CLAUDE.md"), imported_from=imported_from)
    return AssembleInputs(
        m_findings=[],
        content_findings=[],
        client_findings=[],
        ruleset_map=SimpleNamespace(atoms=[atom]),
        scan_root=root,
        filter_agents=None,
        effective_agent="claude",
        lint_result=None,
        project_config=RunContext().project_config(root),
    )


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_json_excluded_object_carries_the_flag(tmp_path: Path) -> None:
    on = json_formatter.format_combined_result(
        RunContext(),
        CombinedResult(omissions=Omissions(excluded_dirs=("ext",), excluded_imported=True)),
        tmp_path,
    )
    off = json_formatter.format_combined_result(
        RunContext(), CombinedResult(omissions=Omissions(excluded_dirs=("ext",))), tmp_path
    )
    assert on["excluded"] == {"dirs": ["ext"], "files": [], "imported_text_counted": True}
    assert off["excluded"]["imported_text_counted"] is False
