"""The MCP `prepare` tool: it maps what `validate` would check and does nothing else."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.pipeline import check_one
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap
from reporails_cli.interfaces.mcp.prepare import prepare_for_path
from tests.fake_models import no_models

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]


def _map(n_files: int = 0) -> RulesetMap:
    return RulesetMap.model_construct(
        schema_version="1",
        embedding_model="m",
        generated_at="t",
        files=tuple(FileRecord(path=f"f{i}.md", content_hash="sha256:0") for i in range(n_files)),
        atoms=(),
    )


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "CLAUDE.md").write_text("# Project\n\nAlways run the tests.\n", encoding="utf-8")
    monkeypatch.setattr(RunContext, "is_initialized", lambda _self: True)
    monkeypatch.setattr(check_one, "model_refusal", lambda _run, _fetch: None)
    return root


def test_prepare_maps_only_the_files_the_targets_name_as_validate_checks_them(project, monkeypatch):
    (project / "prompts").mkdir()
    (project / "prompts" / "review.md").write_text("# Review\n\nAlways run the linter.\n", encoding="utf-8")
    mapped: list[list[str]] = []

    def record(_run, _target, files, **_k):
        mapped.append(sorted(f.name for f in files))
        return _map(len(files))

    monkeypatch.setattr(check_one, "map_instruction_files", record)
    prepare_for_path(RunContext(), str(project), ["prompts/review.md"], project, no_models())
    assert mapped == [["review.md"]]
