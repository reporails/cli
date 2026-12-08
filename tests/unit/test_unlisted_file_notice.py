"""The notice on a named file no agent loads says `checked` only for a file whose content checks ran.

Unit tier: the notice text is a pure function of which files had no content checks, and the cases below
(a run with nothing to check) cannot be reproduced in the behave suite.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap
from reporails_cli.core.platform.policy.content_checks import content_checks_ran, files_without_content_checks
from reporails_cli.interfaces.cli.check_notices import _emit_unlisted_files


def _map_of(tmp_path: Path, *names: str) -> RulesetMap:
    """A map that lists each name by its absolute path and holds no content."""
    return RulesetMap(
        schema_version="1",
        embedding_model="m",
        generated_at="2026-01-01T00:00:00Z",
        files=tuple(
            FileRecord(
                path=str(tmp_path / name), content_hash="sha256:0", loading="on_invocation", co_load="same_folder"
            )
            for name in names
        ),
        atoms=(),
    )


def _unchecked(tmp_path: Path, ruleset_map: RulesetMap | None, names: list[str], *, model: bool = True) -> set[str]:
    out = files_without_content_checks([tmp_path / n for n in names], ruleset_map, safe_resolve, model_available=model)
    return {p.name for p in out}


@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.module(
    "src/reporails_cli/core/platform/policy/content_checks.py",
    "src/reporails_cli/interfaces/cli/check_notices.py",
)
def test_listed_empty_file_had_its_content_checks_run(tmp_path):
    """An empty or frontmatter-only file holds no content yet its checks ran; only the unlisted file did not."""
    ruleset_map = _map_of(tmp_path, "empty.md", "fm.md")
    assert _unchecked(tmp_path, ruleset_map, ["empty.md", "fm.md", "absent.md"]) == {"absent.md"}


@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.module(
    "src/reporails_cli/core/platform/policy/content_checks.py",
    "src/reporails_cli/interfaces/cli/check_notices.py",
)
@pytest.mark.parametrize(
    ("has_map", "model"),
    [(False, True), (True, False), (False, False)],
    ids=["nothing-to-check", "no-model", "neither"],
)
def test_run_that_could_not_check_content_lists_every_file(tmp_path, has_map, model):
    ruleset_map = _map_of(tmp_path, "a.md") if has_map else None
    assert _unchecked(tmp_path, ruleset_map, ["a.md"], model=model) == {"a.md"}


@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.module(
    "src/reporails_cli/core/platform/policy/content_checks.py",
    "src/reporails_cli/interfaces/cli/check_notices.py",
)
@pytest.mark.parametrize(
    ("map_produced", "model", "ran"),
    [(True, True, True), (False, True, False), (True, False, False), (False, False, False)],
)
def test_content_checks_run_only_with_something_to_check_and_a_model(map_produced, model, ran):
    assert content_checks_ran(map_produced=map_produced, model_available=model) is ran


def _notice(tmp_path: Path, capsys: pytest.CaptureFixture[str], names: list[str], unchecked: list[str]) -> str:
    files = [tmp_path / name for name in names]
    for path in files:
        path.write_text("# Notes\n", encoding="utf-8")
    _emit_unlisted_files(
        RunContext(),
        files,
        tmp_path,
        tmp_path,
        "json",
        agent="",
        content_unchecked=frozenset(safe_resolve(tmp_path / name) for name in unchecked),
        scored=True,
    )
    return capsys.readouterr().err


@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.module(
    "src/reporails_cli/core/platform/policy/content_checks.py",
    "src/reporails_cli/interfaces/cli/check_notices.py",
)
def test_file_without_content_checks_is_not_called_checked(tmp_path, capsys):
    err = _notice(tmp_path, capsys, ["copy.md"], ["copy.md"])
    assert err.strip(), "no notice was printed"
    assert "content checks did not run" in err
    assert "checked" not in err


@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.module(
    "src/reporails_cli/core/platform/policy/content_checks.py",
    "src/reporails_cli/interfaces/cli/check_notices.py",
)
def test_only_the_files_whose_content_checks_ran_are_called_checked(tmp_path, capsys):
    err = _notice(tmp_path, capsys, ["a.md", "b.md"], ["b.md"])
    lines = err.strip().splitlines()
    assert len(lines) == 2, lines
    assert "a.md" in lines[0] and "checked" in lines[0]
    assert "b.md" in lines[1] and "checked" not in lines[1] and "did not run" in lines[1]
