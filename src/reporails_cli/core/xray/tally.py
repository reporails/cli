"""The findings of a check, counted per file."""

from __future__ import annotations

from collections.abc import Sequence

from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.dto.pipeline import CheckRun
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.dto.xray_sources import FindingTally
from reporails_cli.core.platform.runtime.merger import severity_counts
from reporails_cli.core.platform.utils.utils import path_key


def tally_of(findings: Sequence[FindingItem]) -> FindingTally:
    """The count of `findings` and the count of each severity."""
    return FindingTally(len(findings), severity_counts(findings))


def tallies_by_file(run: CheckRun, anchors: PathAnchors) -> dict[str, FindingTally]:
    """The tally of every file a run checked, keyed by its project-relative path; a file with no finding holds a
    zero tally."""
    grouped: dict[str, list[FindingItem]] = {path_key(str(path), anchors): [] for path in run.scope.instruction_files}
    for finding in run.result.findings:
        grouped.setdefault(path_key(finding.file, anchors), []).append(finding)
    return {key: tally_of(items) for key, items in grouped.items()}
