"""`ails check --heal` fixes each finding at the place it names, lists decisions, and puts back a file that departs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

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
def test_heal_takes_its_fixes_from_the_workflow_the_report_showed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A finding the report left out for that kind of file is not fixed or listed by `--heal`."""
    from types import SimpleNamespace

    from reporails_cli.interfaces.cli import check_flow

    path = tmp_path / "CLAUDE.md"
    path.write_text(DOC)
    raw = RemediationWorkflow(
        locations=(WorkflowLocation(1, "main", "main", "always", (str(path),), "", ()),),
    )
    shown = RemediationWorkflow(locations=())
    seen: list[Any] = []
    monkeypatch.setattr(check_flow, "_run_heal_pass", lambda *a, **k: seen.append(k["workflow"]))
    state = SimpleNamespace(
        models=no_models(),
        inputs=SimpleNamespace(heal=True, dry_run=False),
        pipeline=SimpleNamespace(
            lint_result=SimpleNamespace(workflow=raw), funnel_error=None, ruleset_map=None, stage_timer=None
        ),
        render=SimpleNamespace(
            heal_authed=True,
            capability_paths=set(),
            result=SimpleNamespace(reply=SimpleNamespace(notices=(), workflow=shown)),
        ),
        run=RunContext(),
        scope=SimpleNamespace(
            instruction_files=[path], effective_agent="claude", exclusions=None, file_type_by_path={}
        ),
        targets=SimpleNamespace(single_path=None, target=tmp_path, output_format="text"),
    )
    check_flow._flow_heal(state)
    assert seen == [shown]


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


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_atoms_of_one_file_spelled_with_and_without_dot_slash_are_planned_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reporails_cli.core.heal import keyed
    from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap

    base = Atom(
        line=1,
        text="a",
        kind="excitation",
        charge="NEUTRAL",
        charge_value=0,
        modality="direct",
        specificity="named",
        position_index=0,
        file_path="CLAUDE.md",
    )
    atoms = (base.model_copy(update={"file_path": "./CLAUDE.md"}), base.model_copy(update={"line": 2}))
    ruleset_map = RulesetMap(
        schema_version="1.0.0", embedding_model="t", generated_at="2026-01-01T00:00:00Z", files=(), atoms=atoms
    )
    seen: list[dict[str, int]] = []

    def build_ops(
        _locations: object, eligible: dict[str, tuple[Atom, ...]], _target: Path
    ) -> tuple[list[object], set[object]]:
        seen.append({f: len(a) for f, a in eligible.items()})
        return [], set()

    monkeypatch.setattr(keyed, "build_ops", build_ops)
    keyed._plan_for(ruleset_map.atoms_by_file, tmp_path, RemediationWorkflow().locations, {"CLAUDE.md": ([], [])}, {})
    assert seen == [{"CLAUDE.md": 2}]
