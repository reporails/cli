"""Mutation-closing behavioral tests for check_orchestration.py.

Each test reddens when a specific operator mutation is reintroduced into the
source (verified with scripts/mutation_probe.py). Scope is LOCAL orchestration
behavior: token classification, capability-path resolution, output dispatch,
the heal-pass gating flag, stage-timing gate, and strict-exit policy.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.classify import capability_paths as cap_paths
from reporails_cli.core.classify import focus_expansion as focus_mod
from reporails_cli.core.discovery.exclusions import no_exclusions
from reporails_cli.core.discovery.walk import file_under_target
from reporails_cli.core.platform.config import vocabulary as vocab_mod
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.config.run_readers import Capabilities
from reporails_cli.core.platform.dto.lexicon import CapabilityVocabulary
from reporails_cli.interfaces.cli import check_orchestration as orch
from tests.fake_models import no_models

# --- L89: _looks_like_windows_path (chained `and`) ---


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("C:\\Users\\x", True),
        ("C:/Users/x", True),
        ("C:", True),
        ("skill:backlog", False),  # alpha + ":" but 3rd char not a slash
        ("a", False),  # too short
        ("1:foo", False),  # leading char not alpha
        ("skills", False),  # no colon
    ],
)
def test_looks_like_windows_path(token, expected):
    assert cap_paths.looks_like_windows_path(token) is expected


# --- L154/L157: _file_under_target ---


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_file_target_matches_exact_file(tmp_path):
    """A file target must match the identical file path (L154 == guard)."""
    tgt = tmp_path / "x.md"
    tgt.write_text("hi", encoding="utf-8")
    assert file_under_target(tgt, tgt) is True


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_file_target_rejects_other_file(tmp_path):
    tgt = tmp_path / "x.md"
    tgt.write_text("hi", encoding="utf-8")
    other = tmp_path / "y.md"
    other.write_text("hi", encoding="utf-8")
    assert file_under_target(other, tgt) is False


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_nonexistent_target_returns_false(tmp_path):
    """A target that is neither file nor dir must return False (L157)."""
    ghost = tmp_path / "does_not_exist"
    f = tmp_path / "f.md"
    f.write_text("hi", encoding="utf-8")
    assert file_under_target(f, ghost) is False


# --- L189/L192/L194: _capability_declared ---


def _patch_vocab(monkeypatch, *, virtual=None, fold=None, decls=None):
    vocab = CapabilityVocabulary(virtual=list(virtual or []), fold=dict(fold or {}))
    monkeypatch.setattr(vocab_mod, "load_capability_vocabulary", lambda: vocab)
    monkeypatch.setattr(Capabilities, "vocabulary", lambda _self: vocab)
    monkeypatch.setattr(
        cap_paths, "available_capabilities", lambda _documents, agent, project_root=None: list(decls or [])
    )


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_virtual_capability_is_declared(monkeypatch, tmp_path):
    """A virtual capability must be declared (L189 `return True`)."""
    _patch_vocab(monkeypatch, virtual=["referenced"], decls=[])
    assert cap_paths.capability_declared(RunContext(), "referenced", "claude", tmp_path) is True


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_config_declared_capability(monkeypatch, tmp_path):
    """A capability present in the agent's decls is declared (L192 `return True`)."""
    _patch_vocab(monkeypatch, decls=["rules"])
    assert cap_paths.capability_declared(RunContext(), "rules", "claude", tmp_path) is True


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_fold_without_declared_member_is_not_declared(monkeypatch, tmp_path):
    """A fold whose members are NOT in decls must NOT declare (L194 `and`)."""
    _patch_vocab(monkeypatch, fold={"agent": ["agents"]}, decls=["other"])
    assert cap_paths.capability_declared(RunContext(), "agent", "claude", tmp_path) is False


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_fold_with_declared_member_is_declared(monkeypatch, tmp_path):
    _patch_vocab(monkeypatch, fold={"agent": ["agents"]}, decls=["agents"])
    assert cap_paths.capability_declared(RunContext(), "agent", "claude", tmp_path) is True


# --- L298: _should_exit_strict short-circuit ---


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_should_exit_strict_false_when_not_strict(tmp_path):
    """Not-strict must always be False (L298 `return False`)."""
    result = SimpleNamespace(findings=[SimpleNamespace(file="a.md")])
    assert orch._should_exit_strict(False, set(), RunContext().home().anchors(tmp_path), result) is False


# --- L253: _emit_stage_timing gate ---


class _FakeTimer:
    def __init__(self, enabled, records):
        self.enabled = enabled
        self.records = records

    def render_lines(self):
        return ["timing 1ms"]


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_stage_timing_silent_for_json(monkeypatch):
    """JSON format must never print stage timing (L253 `==` + first `or`)."""
    calls = []
    monkeypatch.setattr(orch.console, "print", lambda *a, **k: calls.append(a))
    orch._emit_stage_timing(_FakeTimer(enabled=True, records=[1]), "json")
    assert calls == []


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_stage_timing_silent_when_no_records(monkeypatch):
    """No records must suppress output (L253 second `or`)."""
    calls = []
    monkeypatch.setattr(orch.console, "print", lambda *a, **k: calls.append(a))
    orch._emit_stage_timing(_FakeTimer(enabled=True, records=[]), "text")
    assert calls == []


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_stage_timing_prints_when_enabled_text_with_records(monkeypatch):
    calls = []
    monkeypatch.setattr(orch.console, "print", lambda *a, **k: calls.append(a))
    orch._emit_stage_timing(_FakeTimer(enabled=True, records=[1]), "text")
    assert calls  # rendered


# --- L216/L230: _dispatch_output routing ---


def _patch_dispatch(monkeypatch):
    text_calls = []
    monkeypatch.setattr(orch, "print_text_result", lambda *a, **k: text_calls.append(a))
    import reporails_cli.formatters.github as gh
    import reporails_cli.formatters.json as jf

    monkeypatch.setattr(jf, "format_combined_result", lambda *a, **k: {"ok": 1})
    monkeypatch.setattr(gh, "format_combined_annotations", lambda *a, **k: "GHANNOT")
    return text_calls


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_dispatch_json_prints_json_not_text(monkeypatch, capsys, tmp_path):
    """output_format 'json' must route to JSON, not text (L216 `==`)."""
    text_calls = _patch_dispatch(monkeypatch)
    orch._dispatch_output(
        "json", object(), object(), 1.0, funnel_error=None, context=orch.RenderContext(RunContext(), tmp_path, set())
    )
    out = capsys.readouterr().out
    assert '"ok"' in out
    assert text_calls == []


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_dispatch_github_prints_annotations_not_text(monkeypatch, capsys, tmp_path):
    """output_format 'github' must route to GitHub, not text (L230 `==`)."""
    text_calls = _patch_dispatch(monkeypatch)
    orch._dispatch_output(
        "github", object(), object(), 1.0, funnel_error=None, context=orch.RenderContext(RunContext(), tmp_path, set())
    )
    out = capsys.readouterr().out
    assert "GHANNOT" in out
    assert text_calls == []


# --- L51/L64: _resolve_capability_paths_one ---


def _patch_resolve(monkeypatch, *, resolved, expand_ret):
    monkeypatch.setattr(focus_mod, "capability_declared", lambda *a, **k: True)
    monkeypatch.setattr(focus_mod, "resolve_capability", lambda *a, **k: resolved)
    monkeypatch.setattr(focus_mod, "list_capability_targets", lambda *a, **k: [])
    monkeypatch.setattr(focus_mod, "expand_focus", lambda *a, **k: expand_ret)


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_resolved_capability_returns_paths(monkeypatch, tmp_path):
    """A non-None resolution must return its path, not raise (L51 `is None`)."""
    p = tmp_path / "skill.md"
    _patch_resolve(monkeypatch, resolved=p, expand_ret=({p}, ["u"]))
    paths, unresolved = orch._resolve_capability_paths_one(
        RunContext(), "skills", "foo", "claude", project_root=tmp_path, exclusions=no_exclusions(tmp_path)
    )
    assert paths == {p}
    assert unresolved == []


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_agents_capability_triggers_focus_expansion(monkeypatch, tmp_path):
    """Only 'agents' expands focus (L64 `==`)."""
    p = tmp_path / "agent.md"
    _patch_resolve(monkeypatch, resolved=p, expand_ret=({p}, ["unresolved-skill"]))
    _paths, unresolved = orch._resolve_capability_paths_one(
        RunContext(), "agents", "foo", "claude", project_root=tmp_path, exclusions=no_exclusions(tmp_path)
    )
    assert unresolved == ["unresolved-skill"]


# --- L119: _classify_target_token capability-keyword guard ---


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_no_sniff_agent_token_is_path(monkeypatch, tmp_path):
    """With no sniff agent, a bare noun must classify as a path (L119 `and`).

    The `and -> or` mutant would consult is_capability_keyword despite the
    empty agent and mis-route the token to a capability.
    """
    monkeypatch.setattr(cap_paths, "is_capability_keyword", lambda *a, **k: True)
    monkeypatch.setattr(cap_paths, "canonicalize_capability", lambda *a, **k: "skills")
    kind, _payload = cap_paths.classify_target_token(RunContext(), "skills", "", tmp_path)
    assert kind == "path"


# --- L45: not-declared error message fallback ---


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_undeclared_capability_message_shows_none(monkeypatch, tmp_path):
    """The 'Available:' line must read '(none)' when there are no capabilities.

    Normal `join(...) or '(none)'` -> '(none)'; the `or -> and` mutant yields
    an empty string, dropping the '(none)' marker.
    """
    import typer

    printed = []
    monkeypatch.setattr(focus_mod, "capability_declared", lambda *a, **k: False)
    monkeypatch.setattr(focus_mod, "available_capabilities", lambda *a, **k: [])
    monkeypatch.setattr(orch.console, "print", lambda *a, **k: printed.append(str(a)))
    with pytest.raises(typer.Exit):
        orch._resolve_capability_paths_one(
            RunContext(), "skills", "foo", "claude", project_root=tmp_path, exclusions=no_exclusions(tmp_path)
        )
    assert any("(none)" in msg for msg in printed)


# --- L276: heal-pass show flag ---


def _fake_mech(run, ruleset_map, target, workflow, *, dry_run, scope, environment_for, remap):
    return SimpleNamespace(fixes=[], decisions=[], put_back=[])


def _run_heal_capture(monkeypatch, *, isatty, output_format):
    captured = {}
    import reporails_cli.core.lint.suppression as supp

    monkeypatch.setattr(supp, "suppressed_lines", lambda *a, **k: {})
    monkeypatch.setattr(orch, "console", SimpleNamespace(print=lambda *a, **k: captured.setdefault("show", True)))
    monkeypatch.setattr(orch, "_collect_section_suggestions", lambda *a, **k: [])
    monkeypatch.setattr(orch, "_output_heal_results", lambda *a, **k: None)
    monkeypatch.setattr(orch.sys.stdout, "isatty", lambda: isatty, raising=False)
    orch._run_heal_pass(
        Path("."),
        orch.HealScope([], "claude", no_exclusions(Path(".")), no_models()),
        object(),
        True,
        output_format,
        run=RunContext(),
        workflow=object(),
    )
    return captured.get("show", False)


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_heal_show_false_when_not_tty(monkeypatch):
    """No TTY => show is False regardless of format (L276 `and`)."""
    monkeypatch.setattr("reporails_cli.interfaces.cli.check_orchestration.apply_keyed_heal", _fake_mech)
    assert _run_heal_capture(monkeypatch, isatty=False, output_format="text") is False


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_heal_show_false_for_json_even_on_tty(monkeypatch):
    """JSON output => show is False even on a TTY (L276 `!=`)."""
    monkeypatch.setattr("reporails_cli.interfaces.cli.check_orchestration.apply_keyed_heal", _fake_mech)
    assert _run_heal_capture(monkeypatch, isatty=True, output_format="json") is False


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_heal_show_true_on_tty_text(monkeypatch):
    monkeypatch.setattr("reporails_cli.interfaces.cli.check_orchestration.apply_keyed_heal", _fake_mech)
    assert _run_heal_capture(monkeypatch, isatty=True, output_format="text") is True
