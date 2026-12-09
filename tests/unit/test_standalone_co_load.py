"""A named file no agent loads takes its loading, scope and co-load from the agent model."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify.generic_type import classify_named_unlisted, standalone_files, standalone_model
from reporails_cli.core.discovery.exclusions import no_exclusions, with_named
from reporails_cli.core.pipeline.mapping import _apply_run_context
from reporails_cli.core.platform.adapters.payload import _project_files
from reporails_cli.core.platform.config.agent_config_reader import agent_config_at
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch
from reporails_cli.core.platform.dto.pipeline import MapStamp
from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.policy.matching import file_matches

_CLAUDE_MD = "# Project\n\nRun `uv run pytest` before every commit.\n\nNEVER edit files under `dist/`.\n"
_PROMPT = "# review prompt\n\nCheck the code carefully.\n"


def _project(tmp_path: Path) -> tuple[Path, list[Path]]:
    """CLAUDE.md and two near-identical prompts in `prompts/`."""
    (tmp_path / "prompts").mkdir()
    (tmp_path / "CLAUDE.md").write_text(_CLAUDE_MD, encoding="utf-8")
    named = [tmp_path / "prompts" / "review.md", tmp_path / "prompts" / "plan.md"]
    for path in named:
        path.write_text(_PROMPT, encoding="utf-8")
    return tmp_path, named


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.module("src/reporails_cli/core/platform/adapters/payload.py")
@pytest.mark.module("src/reporails_cli/core/pipeline/mapping.py")
def test_a_named_file_no_agent_loads_goes_on_the_wire_with_the_models_loading_and_co_load(tmp_path: Path) -> None:
    root, named = _project(tmp_path)
    run = RunContext()
    unlisted = classify_named_unlisted(
        named,
        lambda: {root / "CLAUDE.md": "main"},
        root,
        listed=lambda path: path.name == "CLAUDE.md",
        listing=frozenset(),
        exclusions=with_named(no_exclusions(root), named),
        standalone=lambda: standalone_model(
            run.rules().config("generic").file_types, run.rules().config_path("generic")
        ).properties,
    )
    ruleset_map = RulesetMap(
        schema_version="1",
        embedding_model="m",
        generated_at="2026-01-01T00:00:00Z",
        files=tuple(
            FileRecord(path=path.relative_to(root).as_posix(), content_hash="sha256:0", loading="session_start")
            for path in (root / "CLAUDE.md", *named)
        ),
        atoms=(),
    )

    _apply_run_context(run, ruleset_map, MapStamp(None, standalone_files(unlisted)), root)

    wire = {f["path"]: f for f in _project_files(ruleset_map, PathAnchors(root, (Path("/nonexistent-home"),)))}
    assert {path: (f["loading"], f["scope"], f.get("co_load"), f["act"]) for path, f in wire.items()} == {
        "CLAUDE.md": ("session_start", "global", None, "always"),
        "prompts/review.md": ("on_invocation", "task_scoped", "same_folder", "manual"),
        "prompts/plan.md": ("on_invocation", "task_scoped", "same_folder", "manual"),
    }


@pytest.mark.unit
@pytest.mark.subsys_platform
@pytest.mark.module("src/reporails_cli/core/platform/policy/matching.py")
@pytest.mark.parametrize(
    ("match", "agnostic", "expected"),
    [
        # A rule naming the loading its type now declares still skips the file: it is chosen by its type.
        (FileMatch(loading="on_invocation"), True, False),
        (FileMatch(loading=["session_start", "on_demand", "on_invocation"]), True, False),
        (FileMatch(type="main", loading=["session_start", "on_invocation"]), True, False),
        # A rule every agent shares that names the main type covers it, as before.
        (FileMatch(type="main"), True, True),
        (FileMatch(type="main"), False, False),
    ],
)
def test_a_named_file_no_agent_loads_is_matched_by_its_type_not_its_loading(
    match: FileMatch, agnostic: bool, expected: bool
) -> None:
    run = RunContext()
    standalone = standalone_model(run.rules().config("generic").file_types, run.rules().config_path("generic"))
    cf = ClassifiedFile(path=Path("prompts/review.md"), file_type="standalone", properties={**standalone.properties})

    assert file_matches(cf, match, agnostic=agnostic) is expected


@pytest.mark.unit
@pytest.mark.subsys_platform
@pytest.mark.module("src/reporails_cli/core/platform/config/agent_config_reader.py")
@pytest.mark.parametrize(
    ("key", "value", "allowed"),
    [("co_load", "same_repo", "same_folder"), ("activation", "sometimes", "agent_decides")],
)
def test_an_agent_config_declaring_an_unknown_closed_value_is_refused_with_file_field_and_values(
    tmp_path: Path, key: str, value: str, allowed: str
) -> None:
    config = tmp_path / "config.yml"
    config.write_text(
        f"agent: generic\nfile_types:\n  standalone:\n    loading: on_invocation\n    {key}: {value}\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigUnreadableError) as refused:
        agent_config_at(config)

    message = str(refused.value)
    assert str(config) in message
    assert f"file_types.standalone.{key}" in message
    assert value in message
    assert allowed in message


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.module("src/reporails_cli/core/classify/generic_type.py")
def test_a_generic_config_without_a_standalone_row_is_refused_with_file_field_and_expectation(tmp_path: Path) -> None:
    config = tmp_path / "core" / "config.yml"
    config.parent.mkdir()
    config.write_text("agent: generic\nfile_types:\n  main:\n    loading: session_start\n", encoding="utf-8")

    with pytest.raises(ConfigUnreadableError) as refused:
        standalone_model(agent_config_at(config).file_types, config)

    message = str(refused.value)
    assert str(config) in message
    assert "file_types.standalone" in message
    assert "must declare" in message
