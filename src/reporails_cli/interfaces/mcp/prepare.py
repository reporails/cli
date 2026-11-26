"""MCP `prepare` tool: map the files a `validate` would check, without checking them.

The map is kept on disk, so the next `validate` with the same `path` and `targets` returns
sooner. Nothing here contacts the server, reads an account or counts as a `validate` call.
"""

from pathlib import Path

from reporails_cli.core.mapper.models import Models
from reporails_cli.core.pipeline.check_one import build_scope_map, resolve_scan_target, scope_for_path
from reporails_cli.core.platform.adapters.daemon_socket import UnixDaemonSocket
from reporails_cli.core.platform.adapters.git_ignore import GitCheckIgnore
from reporails_cli.core.platform.adapters.http_get import http_get
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.pipeline import NO_NAMED_PATHS, NamedPaths, Refusal
from reporails_cli.interfaces.mcp.tools import refusal_payload
from reporails_cli.interfaces.mcp.validate_targets import named_files, resolve_validate_targets, target_tokens


def prepare_for_path(path: str, targets: list[str] | None, project_root: Path, models: Models) -> JsonObject:
    """Map the files `validate(path, targets)` checks; `{"files": n}` is how many are ready.

    Answers `validate`'s own payload for every condition that stops it (model not ready,
    unknown target, missing path, unknown agent), and `mapper_unavailable` when the map
    cannot be built.
    """
    try:
        run = RunContext(GitCheckIgnore())
        named: NamedPaths = NO_NAMED_PATHS
        narrow: frozenset[Path] = frozenset()
        tokens = target_tokens(targets)
        target = Path(path).resolve()
        if tokens and target.exists():
            resolved = resolve_validate_targets(run, tokens, resolve_scan_target(target, project_root)[0])
            if isinstance(resolved, dict):
                return resolved
            named = named_files(resolved)
            narrow = resolved.files | resolved.dirs
        scope = scope_for_path(path, project_root, named, narrow, run=run, fetch=http_get)
        if isinstance(scope, Refusal):
            return {"files": 0} if scope.kind == "empty_project" else refusal_payload(scope)
        ruleset_map, mapper_error = build_scope_map(scope, UnixDaemonSocket(), models)
        if ruleset_map is None:
            return {"error": "mapper_unavailable", "mapper_error": mapper_error}
        return {"files": len(ruleset_map.files)}
    except (FileNotFoundError, ValueError, RuntimeError) as e:
        return {"error": str(e)}
