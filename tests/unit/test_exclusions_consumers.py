"""The run's exclusion set reaches heal, the glob check, the section suggestions and the atom-cap route."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.pipeline.mapping import map_instruction_files
from reporails_cli.core.platform.adapters.payload import project_payload
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import MapStamp
from reporails_cli.core.platform.policy import preflight
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models


class _Console:
    def print(self, *_a: Any, **_k: Any) -> None:
        pass


def _config(project: Path, body: str) -> None:
    (project / ".ails").mkdir(exist_ok=True)
    (project / ".ails" / "config.yml").write_text(body, encoding="utf-8")


def _gs_project(tmp_path: Path, big_lines: int = 0) -> Path:
    project = tmp_path / "proj"
    (project / "ext").mkdir(parents=True)
    _config(project, "generic_scanning: true\nexclude_dirs: [ext]\n")
    (project / "CLAUDE.md").write_text(
        "# Proj\n\nAlways run the tests before pushing.\n\n@ext/big.md\n", encoding="utf-8"
    )
    body = "".join(f"Always keep rule number {i} in mind when editing module {i}.\n\n" for i in range(big_lines or 3))
    (project / "ext" / "big.md").write_text(body, encoding="utf-8")
    return project


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_heal
def test_a_run_maps_only_the_files_it_is_given(tmp_path: Path) -> None:
    project = _gs_project(tmp_path)
    m = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    files = {Path(a.file_path).name for a in m.atoms}
    assert files == {"CLAUDE.md"}


def _route_fixture(tmp_path: Path) -> tuple[Path, int, int]:
    """A project whose `CLAUDE.md` imports `@ext/big.md`; the atoms with and without `ext/` as its own file."""
    project = _gs_project(tmp_path, big_lines=40)
    with_ext = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md", project / "ext" / "big.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    alone = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    return (
        project,
        len(project_payload(with_ext, RunContext().home().anchors(project))["atoms"]),
        len(project_payload(alone, RunContext().home().anchors(project))["atoms"]),
    )


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_funnel
def test_route_names_the_folder_whose_exclusion_brings_the_next_run_under_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, n_with, n_alone = _route_fixture(tmp_path)
    assert n_with > n_alone
    monkeypatch.setattr(preflight, "UNIVERSAL_ATOM_CAP", n_alone)
    both = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md", project / "ext" / "big.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    err = preflight.preflight_oversized(project_payload(both, RunContext().home().anchors(project)), has_api_key=False)
    assert err is not None
    assert err.exclude_route == ("ext",)
    # The next run, with `ext` left out, checks CLAUDE.md alone (the import still counts inside it).
    next_run = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    assert (
        preflight.preflight_oversized(
            project_payload(next_run, RunContext().home().anchors(project)), has_api_key=False
        )
        is None
    )


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_funnel
def test_spliced_bulk_alone_over_the_cap_names_no_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, _n_with, n_alone = _route_fixture(tmp_path)
    monkeypatch.setattr(preflight, "UNIVERSAL_ATOM_CAP", n_alone - 1)
    alone = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    err = preflight.preflight_oversized(project_payload(alone, RunContext().home().anchors(project)), has_api_key=False)
    assert err is not None
    assert err.exclude_route == ()
