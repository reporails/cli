"""`-f json` / `--format github` trailing JSON emit canonical rule IDs.

A bare client-check token (`format`, `orphan`, …) is canonicalized to
`<NS>:<CAT>:<SLOT>` on the wire, with the raw token preserved under `label`
for baseline stability. Already-canonical server IDs pass through untouched.
"""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.dto.platform import CombinedResult, CombinedStats

_ROOT = Path("/proj")


def _result(*findings: FindingItem) -> CombinedResult:
    return CombinedResult(
        findings=tuple(findings),
        cross_file=(),
        quality=None,
        per_file_analysis=(),
        stats=CombinedStats(total_findings=len(findings), errors=0, warnings=len(findings), infos=0),
        offline=True,
        hints=(),
        cross_file_coordinates=(),
    )


def _finding(rule: str) -> FindingItem:
    return FindingItem(file="CLAUDE.md", line=1, severity="warning", rule=rule, message="m")
