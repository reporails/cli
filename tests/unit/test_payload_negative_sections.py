"""The `ns` request key on atoms the real mapper reads out of a file: set on a bare negative
heading and on a list item directly under one, absent everywhere else."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.platform.adapters.payload import project_payload
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors

_ITEMS = "- Use mock objects in tests.\n- Use test doubles in the suite.\n"


def _projected(tmp_path, text: str, extra: dict[str, str] | None = None) -> list[tuple[str, bool]]:
    """(atom text, `ns` set) for every atom of the mapped file, in the payload's own order."""
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from tests.fake_models import no_models

    target = tmp_path / "CLAUDE.md"
    target.write_text(text, encoding="utf-8")
    for name, body in (extra or {}).items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    ruleset = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    payload = project_payload(ruleset, PathAnchors(tmp_path, (Path("/nonexistent-home"),)))
    atoms = [a for a in ruleset.atoms if a.role != "list_object"]
    wire: list[dict[str, Any]] = payload["atoms"]
    assert len(atoms) == len(wire)
    return [(a.text, bool(w.get("ns", False))) for a, w in zip(atoms, wire, strict=True)]


def _flags(rows: list[tuple[str, bool]], *texts: str) -> list[bool]:
    by_text = dict(rows)
    return [by_text[t] for t in texts]


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_list_item_in_an_imported_file_under_a_negative_heading_carries_ns(tmp_path) -> None:
    rows = _projected(
        tmp_path,
        "# Project\n\n@rules.md\n",
        extra={"rules.md": f"## Don'ts\n\n{_ITEMS}"},
    )
    assert _flags(rows, "Don'ts") == [True]
    assert _flags(rows, "Use mock objects in tests.", "Use test doubles in the suite.") == [True, True]
