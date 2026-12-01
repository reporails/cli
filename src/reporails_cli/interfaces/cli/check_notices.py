"""User-facing notices for the ``ails check`` heal path.

Small output emitters split out of ``check_command.py``
so the command module stays focused on orchestration. Each renders in the
active output format — plain console for humans, a single JSON object on the
``json`` / ``github`` machine channels.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from rich.markup import escape as escape_markup

from reporails_cli.core.discovery.walk import own_name_spellings, shown_path
from reporails_cli.core.heal.apply import heal_withheld_for_run
from reporails_cli.core.pipeline.assemble import with_exclusions
from reporails_cli.core.platform.dto.pipeline import Refusal
from reporails_cli.core.platform.dto.platform import CombinedResult, Omissions
from reporails_cli.core.platform.dto.targets import TargetReport
from reporails_cli.formatters.github import escape_workflow_data
from reporails_cli.formatters.text.not_evaluated import RUN_IN_ITS_PROJECT, unevaluated_target_lines
from reporails_cli.formatters.text.verdict import render_excluded_line
from reporails_cli.interfaces.cli.check_orchestration import RenderContext, _dispatch_output
from reporails_cli.interfaces.cli.helpers import _print_no_instruction_files, console
from reporails_cli.interfaces.cli.output_formats import MACHINE_READABLE_CHECK_FORMATS

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext
    from reporails_cli.interfaces.cli.check_flow import CheckState


def _notify_heal_scope_skips(n_skipped: int, output_format: str) -> None:
    """Tell the user heal skipped N files whose real path escapes the named scope.

    Without this a capability/dir heal over symlinks-into-a-shared-tree reports `0 fixes`
    and reads as "nothing to fix" when it actually refused to touch out-of-scope files.
    """
    if n_skipped <= 0 or output_format in MACHINE_READABLE_CHECK_FORMATS:
        return
    console.print(
        f"[dim]{n_skipped} file(s) skipped — they resolve outside the heal scope "
        f"(e.g. an in-tree symlink to a shared tree); heal will not write through them.[/dim]"
    )


def _emit_heal_withheld(
    run: RunContext, output_format: str, *, funnel_error: object, tier: str | None, server_replied: bool
) -> None:
    """Emit why --heal wrote nothing, in the active output format; the diagnosis is still complete.

    Under json/github the diagnosis owns stdout, so the notice goes to stderr — stdout stays a
    single valid JSON object the consumer can parse.
    """
    code, message = heal_withheld_for_run(
        run.has_api_key(),
        error=getattr(funnel_error, "error", None),
        tier=tier,
        funnel_tier=getattr(funnel_error, "tier", None),
        server_replied=server_replied,
    )
    if output_format in MACHINE_READABLE_CHECK_FORMATS:
        print(json.dumps({"error": code, "message": message}), file=sys.stderr)
        return
    console.print(f"[yellow]{message}[/yellow]")


def _emit_unlisted_files(
    run: RunContext, files: list[Path], root: Path, run_folder: Path, output_format: str, *, agent: str
) -> None:
    """Say, in one line, that the named files no agent loads are checked on their own, in the active output format.

    Files whose project is the folder the command runs in are told which agent does not load them and
    that each is checked on its own, and scored unless the run is offline; files
    of another project are told to run the check in that project's folder. One file is named, several are counted.
    Under json/github the diagnosis owns stdout, so the notice goes to stderr."""
    loader = run.rules().display_names([agent])[agent] if agent else "any agent in this project"
    checked = "checked" if run.environment().offline else "checked and scored"
    if root == run_folder and len(files) == 1:
        spelling = next((p for p in own_name_spellings(files[0]) if p.is_relative_to(root)), files[0])
        shown = shown_path(spelling, root)
        message = f"{shown} is not loaded by {loader}; {checked} on its own, without cross-file findings."
    elif root == run_folder:
        message = (
            f"{len(files)} named files are not loaded by {loader}; "
            f"each is {checked} on its own, without cross-file findings."
        )
    elif len(files) == 1:
        message = f"{files[0]} is not an instruction file in the project at {root}; {RUN_IN_ITS_PROJECT}."
    else:
        message = f"{len(files)} named files are not instruction files in the project at {root}; {RUN_IN_ITS_PROJECT}."
    if output_format in MACHINE_READABLE_CHECK_FORMATS:
        print(message, file=sys.stderr)
        return
    console.print(f"[yellow]{message}[/yellow]", soft_wrap=True)


def _emit_target_report(state: CheckState) -> None:
    """Say how the run read its targets: the capability-or-folder words and the targets nothing was checked for.

    The machine formats carry both themselves (JSON in its own keys, github as annotations).
    Text prints them above the result.
    """
    if state.targets.output_format in MACHINE_READABLE_CHECK_FORMATS:
        return
    unevaluated = state.targets.unevaluated
    names = state.run.rules().display_names(t.agent for t in unevaluated if t.agent)
    lines = [n.text for n in state.targets.notices] + unevaluated_target_lines(unevaluated, names)
    for line in lines:
        console.print(f"[yellow]{escape_markup(line)}[/yellow]", soft_wrap=True)


def _emit_heal_scope_refusal(output_format: str) -> None:
    """Emit the --heal scope-safety refusal in the active output format."""
    if output_format in MACHINE_READABLE_CHECK_FORMATS:
        print(
            json.dumps(
                {
                    "error": "heal_requires_target",
                    "message": "--heal writes files and needs an explicit target, --dry-run, or --cwd.",
                }
            )
        )
        return
    console.print(
        "[red]✗ --heal writes to files and needs an explicit target.[/red]\n"
        "  Name what to fix (e.g. [bold]ails check CLAUDE.md --heal[/bold] or "
        "[bold]ails check skills --heal[/bold]),\n"
        "  preview the whole project with [bold]--dry-run[/bold], or opt into a "
        "whole-project rewrite with [bold]--cwd[/bold]."
    )


def _emit_server_refusal(output_format: str, refusal: Refusal) -> None:
    """Emit the server's refusal to serve this run in the active output format."""
    payload = json.dumps({"error": refusal.kind, "message": refusal.message})
    if output_format == "json":
        print(payload)
        return
    if output_format == "github":
        print(f"::error::{escape_workflow_data(refusal.message)}")
        print(payload)
        return
    console.print(f"[red]\u2717[/red] {escape_markup(refusal.message)}")


def _agent_is_pinned(state: CheckState) -> bool:
    """True when the run is set to one agent: ``--agent`` or the configured ``default_agent``."""
    if state.inputs.agent:
        return True

    return bool(state.run.project_config(state.targets.target).default_agent)


def _emit_empty_run(state: CheckState) -> None:
    """Render a run with nothing in scope — through the SAME surfaces a normal run uses.

    A run that discovers no instruction files is an ordinary result over an empty
    finding set, not a different contract. The machine surfaces therefore format an
    empty ``CombinedResult`` with the normal dispatcher, so `json` keeps its one
    top-level shape (``offline`` / ``tier`` / ``quality`` / ``level`` / ``files`` /
    ``stats`` / ``server_error``) and `github` emits an empty annotation set. Emitting
    a second, smaller envelope here instead forced every machine consumer — the
    GitHub Action's ``parse_result.py``, a CI ``min-score`` gate, an agent reading
    the JSON — to branch on two incompatible shapes, and made a scoped run that
    silently matched nothing indistinguishable from a clean one. Text keeps its
    human message, which says plainly that nothing was found.
    """
    if state.targets.output_format in MACHINE_READABLE_CHECK_FORMATS:
        _dispatch_output(
            state.targets.output_format,
            with_exclusions(CombinedResult(), state.render.excluded),
            None,
            0.0,
            funnel_error=None,
            context=RenderContext(
                run=state.run,
                project_root=state.targets.target,
                capability_paths=set(),
                ascii_mode=state.inputs.ascii_mode,
                verbose=state.inputs.verbose,
                targets=TargetReport(tuple(state.targets.unevaluated), tuple(state.targets.notices)),
            ),
        )
        return
    _emit_target_report(state)
    whole_project = not state.targets.capability_specs and all(
        t == state.targets.target for t in state.targets.path_targets
    )
    others = state.scope.detected if whole_project and _agent_is_pinned(state) else None
    _print_no_instruction_files(
        state.run, state.scope.effective_agent, console, others, create_hint=not _agent_has_files(state)
    )
    _print_excluded_record(state)


def _agent_has_files(state: CheckState) -> bool:
    """True when the project already holds instruction files of the run's agent, so there is none to create."""
    return any(a.agent_type.id == state.scope.effective_agent and a.instruction_files for a in state.scope.detected)


def _print_excluded_record(state: CheckState) -> None:
    """Name the folders and files the user left out under the no-files message; nothing when none were."""
    dirs, files = state.render.excluded
    if not (dirs or files):
        return

    render_excluded_line(Omissions(excluded_dirs=dirs, excluded_files=files), scored=False)
