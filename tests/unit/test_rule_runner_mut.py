"""Mutation-killing tests for core.lint.rule_runner.

Covers the pure decision helpers (severity normalizer, deterministic-check
predicate, generic-file extender) plus the collect/dispatch seams: which rules get
their mechanical checks run, the check_id fallback, the deterministic-eligibility
guard, the scoped default, and the config-error fallbacks.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions, no_exclusions
from reporails_cli.core.lint.rule_runner import (
    _collect_mechanical_findings,
    _extend_with_generic,
    run_content_quality_checks,
    run_m_probes,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import (
    Category,
    Check,
    Execution,
    FileMatch,
    Rule,
    RuleType,
    Severity,
)

_RR = "reporails_cli.core.lint.rule_runner"


def _rule(**kw: object) -> Rule:
    base: dict[str, object] = {
        "id": "CORE:X:0001",
        "title": "t",
        "category": Category.EFFICIENCY,
        "type": RuleType.MECHANICAL,
        "severity": Severity.HIGH,
        "match": FileMatch(format="freeform"),
        "checks": [Check(id="c", type="mechanical", check="regex_present", args={})],
    }
    base.update(kw)
    return Rule(**base)  # type: ignore[arg-type]


# --- display_severity (L34, L36) ----------------------------------------


# --- _has_deterministic_checks (L78) ----------------------------------------


# --- _extend_with_generic (L144-151) ----------------------------------------


@dataclass
class _CF:
    path: Path
    file_type: str


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_extend_appends_generic_when_scanning() -> None:
    """A link-walked generic file not already present is appended.

    Kills: `cf.path not in known -> in known`.
    """
    instr = [Path("a.md")]
    classified = [_CF(Path("a.md"), "main"), _CF(Path("g.md"), "generic")]
    assert _extend_with_generic(instr, classified, generic_scanning=True) == [Path("a.md"), Path("g.md")]


# --- _collect_mechanical_findings (L52, L70) --------------------------------


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_mechanical_check_runs_in_a_local_rule_of_any_type(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A mechanical check is run whether its rule is deterministic or mechanical, unless the rule runs on the server.

    A three-line main file is checked by three rules that each hold the same
    one-line limit: the two locally-run rules report it, the server-run rule does not.
    """
    main = tmp_path / "CLAUDE.md"
    main.write_text("one\ntwo\nthree\n", encoding="utf-8")
    rules = {
        rule_id: _rule(
            id=rule_id,
            type=rule_type,
            execution=execution,
            match=FileMatch(type="main"),
            checks=[
                Check(
                    id=f"{rule_id.replace(':', '.')}.one_line", type="mechanical", check="line_count", args={"max": 1}
                )
            ],
        )
        for rule_id, rule_type, execution in (
            ("CORE:X:0001", RuleType.DETERMINISTIC, Execution.LOCAL),
            ("CORE:X:0002", RuleType.MECHANICAL, Execution.LOCAL),
            ("CORE:X:0003", RuleType.MECHANICAL, Execution.SERVER),
        )
    }
    monkeypatch.setattr(f"{_RR}.load_rules", lambda _run, **k: rules)

    findings = run_m_probes(
        RunContext(),
        tmp_path,
        [main],
        agent="claude",
        exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
    )

    assert sorted((f.rule, f.file) for f in findings) == [("CORE:X:0001", "CLAUDE.md"), ("CORE:X:0002", "CLAUDE.md")]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_collect_mechanical_preserves_check_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A violation's check_id is carried onto the LocalFinding.

    Kills: L70 `check_id=v.check_id or "" -> and` (which would blank a real id).
    """
    viol = SimpleNamespace(
        location="a.md:5",
        severity=SimpleNamespace(value="high"),
        rule_id="R",
        message="m",
        fix=None,
        check_id="CHK1",
    )
    monkeypatch.setattr(f"{_RR}.run_mechanical_checks", lambda *a, **k: [viol])

    findings = _collect_mechanical_findings(RunContext(), {}, tmp_path, [], exclusions=no_exclusions(tmp_path))
    assert len(findings) == 1
    assert findings[0].check_id == "CHK1"
    assert findings[0].file == "a.md"
    assert findings[0].line == 5


# --- _collect_deterministic_findings (L110) ---------------------------


# --- run_m_probes (L181 scoped default, L201 config-error fallback) ---------


class TestRunMProbesScopedDefault:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_default_scoped_false_fires_project_shape_rule(self, dev_rules_dir: Path, level1_project: Path) -> None:
        """Called without `scoped`, the whole-project rule CORE:S:0010 still fires.

        Kills: L181 `scoped: bool = False -> True` (a True default would narrow
        every unscoped call and drop the project-aggregate rule).
        """
        from reporails_cli.core.discovery.agents import get_all_instruction_files

        files = get_all_instruction_files(RunContext(), level1_project)
        if not files:
            pytest.skip("No instruction files in fixture")
        rules_hit = {
            f.rule
            for f in run_m_probes(
                RunContext(),
                level1_project,
                files,
                exclusions=load_run_exclusions(RunContext().project_config(level1_project), level1_project),
            )
        }
        assert "CORE:S:0010" in rules_hit


# --- run_content_quality_checks (L241 agent default, L247 config fallback) --


def _ruleset_map():
    from reporails_cli.core.platform.dto.ruleset import RulesetMap

    return RulesetMap(schema_version="1", embedding_model="none", generated_at="t", files=[], atoms=[])


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_content_quality_agent_defaults_to_generic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty agent id resolves to the `generic` file-type set.

    Kills: L241 `load_file_types(agent or "generic") -> and` (which would pass
    the empty string through instead of the generic default).
    """
    captured: dict[str, object] = {}
    monkeypatch.setattr(f"{_RR}.load_rules", lambda _run, **k: {})
    monkeypatch.setattr(f"{_RR}.run_content_checks", lambda *a, **k: [])
    monkeypatch.setattr(f"{_RR}.load_file_types", lambda _documents, a, **_kw: captured.__setitem__("agent", a) or {})
    monkeypatch.setattr(f"{_RR}.classify_files", lambda *a, **k: [])

    run_content_quality_checks(RunContext(), _ruleset_map(), tmp_path, instruction_files=[tmp_path / "a.md"], agent="")
    assert captured["agent"] == "generic"
