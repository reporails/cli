"""A keyed heal over the local environment and no daemon: the fixes written, the decisions and the files put back."""

from __future__ import annotations

from pathlib import Path

from reporails_cli.core.heal.apply import apply_keyed_heal, heal_remap
from reporails_cli.core.platform.adapters.project_environment import LocalProjectEnvironment
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import RemediationWorkflow
from reporails_cli.core.platform.dto.heal import KeyedResult, WriteScope
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models


def keyed_fixes(
    run: RunContext,
    ruleset_map: RulesetMap | None,
    root: Path,
    workflow: RemediationWorkflow | None,
    *,
    dry_run: bool,
    allowed_files: list[Path] | None = None,
    suppressed: dict[Path, set[int]] | None = None,
) -> KeyedResult:
    """`apply_keyed_heal` over `root`, writing only within `allowed_files`, re-mapping through a silent daemon."""
    configured = run.configured_root(root)
    return apply_keyed_heal(
        run,
        ruleset_map,
        configured,
        workflow,
        dry_run=dry_run,
        scope=WriteScope(allowed_files, suppressed),
        environment_for=LocalProjectEnvironment,
        remap=heal_remap(run, configured.root, FakeDaemonTransport(), no_models(), frozenset()),
    )
