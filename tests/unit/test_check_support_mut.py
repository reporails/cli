"""Mutation-killing behavioral tests for `check_support` helpers.

Targets survivors in `serialize_match`, `_resolve_rule_token`,
`apply_generic_scan`, and `_arm_check_timeout`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.pipeline.mapping import apply_generic_scan
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import ClassifiedFile


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_generic_scan_passes_scanning_true(monkeypatch: pytest.MonkeyPatch) -> None:
    # Kills L120 `True -> False`: classify_files must receive generic_scanning=True.
    captured: dict[str, object] = {}

    def fake_classify(
        scan_root: Path,
        files: list[Path],
        file_types: list[object],
        run: object,
        generic_scanning: bool = False,
        exclusions=None,
    ):
        captured["generic_scanning"] = generic_scanning
        return []

    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.classify_files", fake_classify)
    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.load_file_types", lambda documents, agent, config: [])
    apply_generic_scan(RunContext(), Path("/proj"), [], "claude", generic_scanning=True, targeted=False)
    assert captured["generic_scanning"] is True


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_generic_scan_import_extra_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    # Kills L130 `== -> !=` and `and -> or`: only UNSEEN generic files enter import_extra.
    target = Path("/proj")
    instruction_files = [target / "A.md"]  # already seen
    classified = [
        ClassifiedFile(path=target / "A.md", file_type="generic"),  # generic but seen -> excluded
        ClassifiedFile(path=target / "B.md", file_type="generic"),  # generic + unseen -> included
        ClassifiedFile(path=target / "C.md", file_type="referenced"),  # not generic -> excluded
    ]
    monkeypatch.setattr(
        "reporails_cli.core.pipeline.mapping.classify_files",
        lambda scan_root, files, file_types, run, generic_scanning=False, exclusions=None: classified,
    )
    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.load_file_types", lambda documents, agent, config: [])

    import_extra, _ft_by_path = apply_generic_scan(
        RunContext(), target, instruction_files, "claude", generic_scanning=True, targeted=False
    )

    assert (target / "B.md") in import_extra
    assert (target / "A.md") not in import_extra
    assert (target / "C.md") not in import_extra
