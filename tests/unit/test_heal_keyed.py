"""`ails check --heal` fixes each finding at the place it names, lists decisions, and puts back a file that departs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.heal.keyed import put_back_line
from reporails_cli.core.pipeline.mapping import map_instruction_files
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
from reporails_cli.core.platform.dto.pipeline import MapStamp
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models
from tests.keyed_heal import keyed_fixes

pytestmark = [pytest.mark.unit, pytest.mark.subsys_heal]

DOC = """# Demo

Always run the **linter** before you commit.

Never edit **generated** files by hand.

Run build.sh before every commit.

Open settings.json and edit it.
"""


ALL = ((3, "unbold", "bold"), (7, "code", "format"), (9, "code", "format"))


class _Console:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def print(self, msg: str = "") -> None:
        self.lines.append(msg)


def _run(
    tmp_path: Path,
    *rows: tuple[int, str, str],
    text: str = DOC,
    dry_run: bool = False,
    suppressed: dict[Path, set[int]] | None = None,
    allowed: bool = True,
) -> tuple[Any, Path]:
    """Heal `CLAUDE.md` with a workflow of `(line, op, rule)` rows, each on the one atom of its line."""
    path = tmp_path / "CLAUDE.md"
    if not path.exists():
        path.write_bytes(text.encode())
    m = map_instruction_files(
        RunContext(),
        tmp_path,
        [path],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    items = tuple(LocationFinding(rule, str(path), line, _pi(m, line), op) for line, op, rule in rows)
    wf = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (str(path),), "", items),))
    res = keyed_fixes(
        RunContext(),
        m,
        tmp_path,
        wf,
        dry_run=dry_run,
        allowed_files=[path] if allowed else [],
        suppressed=suppressed or {},
    )
    return res, path


def _pi(m: Any, line: int) -> int | None:
    return next((a.position_index for a in m.atoms if a.line == line), None)


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.requires_model
def test_a_written_file_is_put_back_when_the_remap_yields_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No mapper can check the result: every written file is restored and reported under the `remap` check."""
    import reporails_cli.core.heal.apply as heal_apply_mod

    monkeypatch.setattr(heal_apply_mod, "map_instruction_files", lambda *_a, **_k: None)
    path = tmp_path / "CLAUDE.md"
    path.write_bytes(DOC.encode())
    res, _ = _run(tmp_path, (7, "code", "format"))
    assert path.read_bytes() == DOC.encode()
    assert res.fixes == []
    assert [(p["file"], p["check"]) for p in res.put_back] == [(str(path), "remap")]
    assert put_back_line(res.put_back[0]) == (f"put back: {path} (the written file could not be re-mapped to check it)")


def _heal_cli(tmp_path: Path) -> Any:
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.main import app

    return CliRunner().invoke(app, ["check", str(tmp_path), "--heal"])


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_heal_with_the_server_unreachable_says_no_fixes_arrived_not_pro(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A signed-in run whose server cannot be reached changes nothing and does not ask for a Pro account."""
    path = tmp_path / "CLAUDE.md"
    path.write_text(DOC)
    monkeypatch.setenv("AILS_API_KEY", "k")
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    result = _heal_cli(tmp_path)
    assert path.read_text() == DOC
    assert "Pro account" not in result.output
    assert "sent no fixes" in result.output


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_heal_signed_out_changes_nothing_and_points_to_login(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """With no key and no stored login, no file changes and the sign-in line is printed."""
    home = tmp_path / "home"
    home.mkdir()
    project = tmp_path / "proj"
    project.mkdir()
    path = project / "CLAUDE.md"
    path.write_text(DOC)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("AILS_API_KEY", raising=False)
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    result = _heal_cli(project)
    assert path.read_text() == DOC
    assert "ails login" in result.output


def _hand_map(*files: Path) -> tuple[Any, RemediationWorkflow]:
    """A map with one `build.sh` atom on line 2 of each file, and a workflow with a `code` row on each."""
    from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap

    atoms = tuple(
        Atom(
            line=2,
            text="Run build.sh before every commit.",
            plain_text="Run build.sh before every commit.",
            kind="paragraph",
            charge="IMPERATIVE",
            charge_value=1,
            modality="imperative",
            specificity="named",
            unformatted_code=["build.sh"],
            file_path=str(f),
        )
        for f in files
    )
    rmap = RulesetMap(schema_version="1", embedding_model="m", generated_at="now", files=(), atoms=atoms)
    items = tuple(LocationFinding("format", str(f), 2, 0, "code") for f in files)
    wf = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (), "", items),))
    return rmap, wf


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.requires_model
def test_a_file_whose_imports_expand_is_fixed_on_its_own_lines_only(tmp_path: Path) -> None:
    """The line of its own is fixed; an instruction written in the imported file is left where it is."""
    main, imported = tmp_path / "CLAUDE.md", tmp_path / "README.md"
    main.write_text("@README.md\n\nRun build.sh before every commit.\n")
    imported.write_text("Open settings.json and edit it.\nKeep notes short.\n")
    before = imported.read_bytes()
    m = map_instruction_files(
        RunContext(),
        tmp_path,
        [main],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    own = next(a for a in m.atoms if not a.imported_from)
    taken = next(a for a in m.atoms if a.imported_from and a.unformatted_code)
    items = (
        LocationFinding("format", str(main), own.line, own.position_index, "code"),
        LocationFinding("format", str(main), taken.line, taken.position_index, "code"),
    )
    wf = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (str(main),), "", items),))
    res = keyed_fixes(
        RunContext(),
        m,
        tmp_path,
        wf,
        dry_run=False,
        allowed_files=[main],
        suppressed={},
    )
    assert main.read_text() == "@README.md\n\nRun `build.sh` before every commit.\n"
    assert imported.read_bytes() == before
    assert [f["line"] for f in res.fixes] == [3]
    assert res.decisions == [] and res.put_back == []


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.requires_model
def test_a_repeated_line_is_removed_and_the_file_is_not_put_back(tmp_path: Path) -> None:
    """The deleted copy is the planned dedupe, not a lost instruction."""
    from reporails_cli.core.platform.dto.diagnostics import LocationRelation

    a, b = tmp_path / "CLAUDE.md", tmp_path / "AGENTS.md"
    a.write_text(
        "# Demo\n\nRun `uv run pytest` before you commit.\n\nUse `ruff` for linting.\n\nKeep functions short.\n"
    )
    b.write_text("# Other\n\nUse `ruff` for linting.\n\nWrite tests first.\n")
    m = map_instruction_files(
        RunContext(),
        tmp_path,
        [a, b],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    rel = LocationRelation("CORE:C:0044", str(a), 5, str(b), 3, op="dedupe", expect={})
    wf = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (str(a),), "", (), (rel,)),))
    res = keyed_fixes(
        RunContext(),
        m,
        tmp_path,
        wf,
        dry_run=False,
        allowed_files=[a, b],
        suppressed={},
    )
    assert res.put_back == []
    assert [f["line"] for f in res.fixes] == [5]
    assert "Use `ruff`" not in a.read_text()
    assert "Keep functions short." in a.read_text()


def test_build_ops_keeps_only_the_ops_the_heal_vocabulary_names(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from reporails_cli.core.heal.keyed import build_ops
    from reporails_cli.core.platform.dto.diagnostics import LocationRelation

    path = tmp_path / "CLAUDE.md"
    path.write_bytes(DOC.encode())
    items = tuple(
        LocationFinding("CORE:C:0001", str(path), 7, None, op) for op in ("code", "together", "frobnicate", "")
    )
    relations = tuple(
        LocationRelation("CORE:C:0002", str(path), 9, str(path), 3, op) for op in ("together", "reshuffle")
    )
    wf = RemediationWorkflow(
        locations=(WorkflowLocation(1, "main", "main", "always", (str(path),), "", items, relations),)
    )

    with caplog.at_level("WARNING", logger="reporails_cli.core.heal.keyed"):
        ops, keys = build_ops(wf.locations, {str(path): []}, tmp_path)

    assert [o.op for o in ops] == ["code"]
    assert keys == {(ops[0].file, 7, None, "code")}
    warned = [r.getMessage() for r in caplog.records]
    assert len(warned) == 2
    assert "frobnicate" in warned[0] and "CORE:C:0001" in warned[0]
    assert "reshuffle" in warned[1] and "CORE:C:0002" in warned[1]
