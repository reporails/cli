"""Claude Code's own setting for which project instruction files it loads.

Claude Code reads `AGENTS.md` through a built-in plugin. The value at
`pluginConfigs["cc-plugin-agents-md@builtin"].options.instructionFiles` picks what loads;
before Claude Code 2.1.285 the plugin's ID was `agents-md@builtin`, and both IDs are read:

- `claude-md-or-agents-md` (the default): `CLAUDE.md` files, or `AGENTS.md` files when
  no `CLAUDE.md`, `.claude/CLAUDE.md` or `CLAUDE.local.md` sits in the working directory
  or above it.
- `claude-md-and-agents-md`: both, each directory's `CLAUDE.md` first.
- `claude-md`: `CLAUDE.md` files only.
- `managed-only`: the organization's managed `CLAUDE.md` only; every `AGENTS.md` is left out.

Claude Code honours the value in the user's settings and in managed settings (managed
wins; the cache of the organization's server-managed settings, `~/.claude/remote-settings.json`,
ranks first) and ignores it in a project's own settings files. A plugin turned off through
`enabledPlugins` leaves `CLAUDE.md` files only. The settings files are the ones Claude's
`config` file type declares, so this reader and discovery name the same files.
"""

from __future__ import annotations

import glob
import json
import logging
import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.platform.config.agent_config_reader import get_agent_config_path, read_agent_config
from reporails_cli.core.platform.contract.errors import ClaudeSettingsUnreadableError
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue, as_object, pattern_list
from reporails_cli.core.platform.dto.claude_modes import (
    CLAUDE_INSTRUCTION_MODES,
    MODE_CLAUDE_MD,
    MODE_CLAUDE_MD_OR_AGENTS_MD,
    ClaudeInstructionMode,
)
from reporails_cli.core.platform.dto.mcp import McpDeclaration
from reporails_cli.core.platform.utils.git import git_root
from reporails_cli.core.platform.utils.utils import is_rooted_pattern

if TYPE_CHECKING:  # annotation only: the hook path reads settings without loading the x-ray records
    from reporails_cli.core.platform.config.run_context import RunContext
    from reporails_cli.core.platform.dto.xray_sources import ArtifactScope

logger = logging.getLogger(__name__)

# The built-in plugin's ID since Claude Code 2.1.285, then its earlier one. When one file sets
# both, the current ID wins.
AGENTS_MD_PLUGINS = ("cc-plugin-agents-md@builtin", "agents-md@builtin")
# The two keys of a managed source that are not policy: a source holding only these delivers no policy.
# https://code.claude.com/docs/en/managed-settings#how-claude-code-combines-managed-sources
_CONTROL_KEYS = frozenset({"wslInheritsWindowsSettings", "managedSourcesBehavior"})

# The problems of an unreadable server-managed cache, collected inside `leaving_out_unreadable_cache`.
_CACHE_PROBLEMS: ContextVar[list[str] | None] = ContextVar("claude_cache_problems", default=None)


def _scope_patterns(rules_root: Path, file_type: str) -> dict[str, list[str]]:
    """Scope name -> file patterns, from Claude's `file_type` file type in the config under `rules_root`."""
    data = read_agent_config(get_agent_config_path("claude", rules_root))
    if data is None:
        return {}
    scopes = as_object(as_object(as_object(data.get("file_types")).get(file_type)).get("scopes"))
    return {str(name): pattern_list(as_object(spec).get("patterns")) for name, spec in scopes.items()}


def _settings_patterns(rules_root: Path) -> dict[str, list[str]]:
    """Scope name -> settings-file patterns, from Claude's `config` file type under `rules_root`."""
    return _scope_patterns(rules_root, "config")


def _expand(patterns: list[str], project_root: Path | None) -> list[Path]:
    """Existing files for `patterns`; relative ones resolve against `project_root`."""
    files: list[Path] = []
    for pattern in patterns:
        if is_rooted_pattern(pattern):
            expanded = str(Path(pattern).expanduser())
        elif project_root is not None:
            expanded = str(project_root / pattern)
        else:
            continue
        if "*" in expanded:
            files.extend(Path(p) for p in sorted(glob.glob(expanded)) if not Path(p).name.startswith("."))
        else:
            files.append(Path(expanded))
    return [f for f in files if _is_readable_file(f)]


def _local_settings(scopes: dict[str, list[str]], project_root: Path | None) -> list[Path]:
    """The local settings files Claude Code reads for a session in `project_root`: the project folder's and, when
    the folder sits inside a git repository, the repository root's. The project's shared settings are read from
    the project folder only.
    https://code.claude.com/docs/en/settings.md"""
    patterns = scopes.get("local", [])
    files = _expand(patterns, project_root)
    if project_root is None:
        return files
    root = git_root(project_root)
    if root is None or root == Path(os.path.abspath(project_root)):
        return files
    return [*(f for f in _expand(patterns, root) if f not in files), *files]


def _is_readable_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:  # a settings path under a folder the user cannot read counts as absent
        return False


def _read_json(path: Path, *, strict: bool = False) -> JsonObject:
    """A settings file's object; an unreadable or non-object file reads as empty, or with `strict` (the
    server-managed cache) raises `ClaudeSettingsUnreadableError`."""
    try:
        data: JsonValue = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        if strict:
            raise ClaudeSettingsUnreadableError(f"{path}: cannot be read as JSON ({exc})") from exc
        logger.debug("Claude settings file unreadable: %s", path, exc_info=True)
        return {}
    if strict and not isinstance(data, dict):
        raise ClaudeSettingsUnreadableError(f"{path}: not a JSON object")
    return as_object(data)


@contextmanager
def leaving_out_unreadable_cache() -> Iterator[list[str]]:
    """Within the block an unreadable server-managed cache is left out instead of raising; each problem is
    appended to the yielded list, for a caller that shows the problem and keeps listing."""
    problems: list[str] = []
    token = _CACHE_PROBLEMS.set(problems)
    try:
        yield problems
    finally:
        _CACHE_PROBLEMS.reset(token)


def _remote_cache(scopes: dict[str, list[str]]) -> dict[Path, JsonObject]:
    """The server-managed cache files that deliver a policy key, each with its settings."""
    cache: dict[Path, JsonObject] = {}
    for path in _expand(scopes.get("remote", []), None):
        try:
            data = _read_json(path, strict=True)
        except ClaudeSettingsUnreadableError as exc:
            problems = _CACHE_PROBLEMS.get()
            if problems is None:
                raise
            problems.append(str(exc))
            continue
        if _holds_policy(data):
            cache[path] = data
    return cache


def _holds_policy(data: JsonObject) -> bool:
    return any(key not in _CONTROL_KEYS for key in data)


def _managed_files(scopes: dict[str, list[str]]) -> list[Path]:
    """Managed settings in merge order, lowest first. Claude Code's managed tier uses the first source that
    delivers a policy key, server-managed settings (the `remote` scope's cache) before the files:
    `managed-settings.json`, then drop-ins alphabetically. With `managedSourcesBehavior` `"merge"` on the
    selected source, every source that delivers one is used, the server-managed one ranked highest. A
    malformed cache raises `ClaudeSettingsUnreadableError`."""
    files = _expand(scopes.get("managed", []), None) + _expand(scopes.get("managed_dropin", []), None)
    remote = _remote_cache(scopes)
    if not remote:
        return files
    if not any(data.get("managedSourcesBehavior") == "merge" for data in remote.values()):
        return list(remote)
    return [path for path in files if _holds_policy(_read_json(path))] + list(remote)


def _mode_value(data: JsonObject) -> str | None:
    configs = data.get("pluginConfigs")
    if not isinstance(configs, dict):
        return None
    for plugin in AGENTS_MD_PLUGINS:
        entry = configs.get(plugin)
        options = entry.get("options") if isinstance(entry, dict) else None
        value = options.get("instructionFiles") if isinstance(options, dict) else None
        if isinstance(value, str):
            return value
    return None


def _enabled_value(data: JsonObject) -> bool | None:
    enabled = data.get("enabledPlugins")
    if not isinstance(enabled, dict):
        return None
    for plugin in AGENTS_MD_PLUGINS:
        value = enabled.get(plugin)
        if isinstance(value, bool):
            return value
    return None


def _last_set[T](files: list[Path], read: Callable[[JsonObject], T | None]) -> T | None:
    """The value the last file in `files` sets (later files override earlier ones), else None."""
    found: T | None = None
    for path in files:
        value = read(_read_json(path))
        if value is not None:
            found = value
    return found


def claude_instruction_files_mode(project_root: Path, rules_root: Path) -> ClaudeInstructionMode:
    """The Claude Code `instructionFiles` mode in effect for a session in `project_root`.

    Managed settings outrank the user's settings. A missing or unknown value is the
    default mode. When the built-in `AGENTS.md` plugin is turned off, the mode is `claude-md`:
    `enabledPlugins` is read from every scope, managed first, then the project's local
    and shared settings, then the user's.
    """
    scopes = _settings_patterns(rules_root)
    managed = _managed_files(scopes)
    user = _expand(scopes.get("user", []), None)
    local = _local_settings(scopes, project_root)
    project = _expand(scopes.get("project", []), project_root)

    for files in (managed, local, project, user):
        enabled = _last_set(files, _enabled_value)
        if enabled is not None:
            if not enabled:
                return MODE_CLAUDE_MD
            break

    for files in (managed, user):
        value = _last_set(files, _mode_value)
        if value is not None:
            return CLAUDE_INSTRUCTION_MODES.get(value, MODE_CLAUDE_MD_OR_AGENTS_MD)
    return MODE_CLAUDE_MD_OR_AGENTS_MD


def _cleanup_days_value(data: JsonObject) -> int | None:
    value = data.get("cleanupPeriodDays")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _unmanaged_files(scopes: dict[str, list[str]], project_root: Path | None) -> list[Path]:
    """Claude Code's settings files below managed settings, lowest precedence first: user, project, local."""
    return (
        _expand(scopes.get("user", []), None)
        + _expand(scopes.get("project", []), project_root)
        + _local_settings(scopes, project_root)
    )


def _precedence_files(scopes: dict[str, list[str]], project_root: Path | None) -> list[Path]:
    """Claude Code's settings files from lowest to highest precedence: user, project, local, managed."""
    return _unmanaged_files(scopes, project_root) + _managed_files(scopes)


def claude_settings_files(project_root: Path, rules_root: Path) -> tuple[Path, ...]:
    """Claude Code's settings files that exist for a session in `project_root`, lowest precedence first: the
    user's, the project's shared and local ones (the local one also from the git repository root above the project
    folder), then managed settings."""
    return tuple(_precedence_files(_settings_patterns(rules_root), project_root))


def _turning_off(files: list[Path], values: dict[Path, JsonValue]) -> Path | None:
    """The file whose `disableAllHooks: true` is the value in effect over `files` (lowest precedence first): the last
    file that sets the key, when it sets it true. `values` holds each file's `disableAllHooks` as written."""
    found: Path | None = None
    for path in files:
        value = values[path]
        if isinstance(value, bool):
            found = path if value else None
    return found


def hooks_switch(project_root: Path, rules_root: Path) -> Callable[[Path], Path | None]:
    """For a session in `project_root`, a function from the file a hook is declared in to the settings file whose
    `disableAllHooks: true` turns that hook off, None when none does. Each settings file is read once, when this is
    called, however many hook files the function is asked about.

    Claude Code reads the value that remains after settings precedence (user, project, local, then managed, the last
    to set it winning), except that `disableAllHooks` in any other file cannot turn off a hook managed settings
    declare: only a managed file can. https://code.claude.com/docs/en/hooks. An unreadable server-managed cache is
    left out, as the file listing leaves it out."""
    scopes = _settings_patterns(rules_root)
    with leaving_out_unreadable_cache():
        managed = _managed_files(scopes)
    everything = [*_unmanaged_files(scopes, project_root), *managed]
    values = {path: _read_json(path).get("disableAllHooks") for path in dict.fromkeys(everything)}
    managed_off = _turning_off(managed, values)
    any_off = _turning_off(everything, values)
    managed_real = {os.path.realpath(path) for path in managed}

    def turned_off(declared_in: Path) -> Path | None:
        return managed_off if os.path.realpath(declared_in) in managed_real else any_off

    return turned_off


def enabled_plugins(project_root: Path, rules_root: Path) -> dict[str, bool]:
    """Each plugin id the settings files turn on or off, merged key by key: the highest source that names
    an id decides it. An id no file names is absent (the plugin's own `defaultEnabled` applies)."""
    merged: dict[str, bool] = {}
    for path in _precedence_files(_settings_patterns(rules_root), project_root):
        enabled = _read_json(path).get("enabledPlugins")
        if isinstance(enabled, dict):
            merged.update({str(plugin): value for plugin, value in enabled.items() if isinstance(value, bool)})
    return merged


def claude_cleanup_period_days(project_root: Path | None, rules_root: Path) -> int | None:
    """Days Claude Code keeps a session, from its `cleanupPeriodDays` setting, or None when no
    settings file sets a positive whole number. Files are read in Claude Code's precedence: the
    user's, then the project's shared and local ones, then managed settings, the last to set it
    winning. It is Claude Code's setting, so an invalid value reads as unset."""
    return _last_set(_precedence_files(_settings_patterns(rules_root), project_root), _cleanup_days_value)


def claude_synced_account_folder(run: RunContext) -> str | None:
    """The name of the folder under `~/.claude/skills/synced/` that holds the skills synced from the signed-in
    claude.ai account, `<organizationUuid>_<accountUuid>`; None when `~/.claude.json` names no signed-in account.

    https://code.claude.com/docs/en/skills documents `~/.claude/skills/synced/` for skills downloaded from
    claude.ai. The per-account folder below it and its name are not documented: observed on Claude Code 2.1.308,
    2026-10-31, where the folder of the account `~/.claude.json` names under `oauthAccount` is the one whose skills
    the session lists.
    """
    for path in _expand(_scope_patterns(run.rules_root(), "mcp").get("user", []), None):
        folder = _account_folder(run, path)
        if folder is not None:
            return folder
    return None


def _account_folder(run: RunContext, path: Path) -> str | None:
    """The account folder the file at `path` names; the run parses the file once per path as written."""
    accounts = run.claude().accounts
    if path in accounts:
        return accounts[path]
    account = as_object(_read_json(path).get("oauthAccount"))
    organization, uuid = account.get("organizationUuid"), account.get("accountUuid")
    named = isinstance(organization, str) and isinstance(uuid, str) and organization and uuid
    folder = f"{organization}_{uuid}" if named else None
    accounts[path] = folder
    return folder


def _declared_in(data: JsonObject, *, wrapped: bool) -> list[str]:
    """The server names an `mcpServers` map names; the map is the object's `mcpServers` value, or the object
    itself when `wrapped` is false."""
    servers = data.get("mcpServers") if wrapped else data
    return [name for name, spec in as_object(servers).items() if isinstance(spec, dict)]


def _plugin_mcp_paths(plugin_root: Path) -> tuple[Path, Path]:
    """A plugin's `.mcp.json` and its manifest: the two files it can declare servers in."""
    return plugin_root / ".mcp.json", plugin_root / ".claude-plugin" / "plugin.json"


def _plugin_mcp_files(plugin_root: Path) -> list[tuple[Path, JsonObject, bool]]:
    """The files a plugin declares servers in: its `.mcp.json` and, when it carries an inline `mcpServers` map, its
    manifest. A `.mcp.json` is read with or without an `mcpServers` wrapper."""
    files: list[tuple[Path, JsonObject, bool]] = []
    mcp_file, manifest = _plugin_mcp_paths(plugin_root)
    if _is_readable_file(mcp_file):
        data = _read_json(mcp_file)
        files.append((mcp_file, data, isinstance(data.get("mcpServers"), dict)))
    if _is_readable_file(manifest):
        data = _read_json(manifest)
        if isinstance(data.get("mcpServers"), dict):
            files.append((manifest, data, True))
    return files


def _project_entry(project_root: Path, rules_root: Path) -> JsonObject:
    """What the user's `~/.claude.json` records for the project at `project_root`; empty when it records none."""
    for path in _expand(_scope_patterns(rules_root, "mcp").get("user", []), None):
        projects = as_object(_read_json(path).get("projects"))
        for key in (str(project_root), str(project_root.resolve())):
            if key in projects:
                return as_object(projects[key])
    return {}


def mcp_declarations(
    project_root: Path, plugins: Sequence[tuple[str, Path]], rules_root: Path
) -> tuple[McpDeclaration, ...]:
    """Every MCP server the configuration declares for a session in `project_root`, the one Claude Code connects
    first: the managed file, the project's own entry in `~/.claude.json`, the project's `.mcp.json`, the user's
    entry in `~/.claude.json` and each of `plugins`' servers, with the file each is declared in. A plugin is named
    by its id before the `@`."""
    scopes = _scope_patterns(rules_root, "mcp")
    found: list[McpDeclaration] = []
    claude_json = _expand(scopes.get("user", []), None)
    sources: list[tuple[ArtifactScope, Path, JsonObject, bool]] = [
        ("managed", path, _read_json(path), True) for path in _managed_files(scopes)
    ]
    sources += [("local", path, _project_entry(project_root, rules_root), True) for path in claude_json]
    sources += [("project", path, _read_json(path), True) for path in _expand(scopes.get("project", []), project_root)]
    sources += [("user", path, _read_json(path), True) for path in claude_json]
    found.extend(
        McpDeclaration(name, scope, None, str(path))
        for scope, path, data, wrapped in sources
        for name in _declared_in(data, wrapped=wrapped)
    )
    for plugin_id, plugin_root in plugins:
        plugin = plugin_id.split("@", 1)[0]
        found.extend(
            McpDeclaration(name, "plugin", plugin, str(path))
            for path, data, wrapped in _plugin_mcp_files(plugin_root)
            for name in _declared_in(data, wrapped=wrapped)
        )
    return tuple(found)


def mcp_config_files(project_root: Path, plugins: Sequence[tuple[str, Path]], rules_root: Path) -> tuple[Path, ...]:
    """The files `mcp_declarations` and `mcp_turned_off` read for a session in `project_root`, whether they exist
    or not: the managed, user and project files and each of `plugins`' `.mcp.json` and manifest."""
    scopes = _scope_patterns(rules_root, "mcp")
    files = [
        *_managed_files(scopes),
        *_expand(scopes.get("user", []), None),
        *_expand(scopes.get("project", []), project_root),
    ]
    for _, plugin_root in plugins:
        files.extend(_plugin_mcp_paths(plugin_root))
    return tuple(dict.fromkeys(files))


def mcp_turned_off(project_root: Path, rules_root: Path) -> frozenset[str]:
    """The servers `~/.claude.json` turns off for the project at `project_root`: its `disabledMcpServers` (a user,
    managed or claude.ai server by name, a plugin's as `plugin:<plugin>:<server>`) and the `.mcp.json` servers it
    rejects in `disabledMcpjsonServers`."""
    entry = _project_entry(project_root, rules_root)
    off: set[str] = set()
    for key in ("disabledMcpServers", "disabledMcpjsonServers"):
        listed = entry.get(key)
        if isinstance(listed, list):
            off.update(item for item in listed if isinstance(item, str))
    return frozenset(off)


class ClaudeSettings:
    """Claude Code's settings and MCP configuration as one run reads them: each method is the module function of
    the same name, reading through the run's rules root. `accounts` keeps the account folder each `~/.claude.json`
    names."""

    def __init__(self, run: RunContext) -> None:
        self._run = run
        self.accounts: dict[Path, str | None] = {}

    def claude_instruction_files_mode(self, project_root: Path) -> ClaudeInstructionMode:
        """The Claude Code `instructionFiles` mode in effect for a session in `project_root`."""
        return claude_instruction_files_mode(project_root, self._run.rules_root())

    def claude_synced_account_folder(self) -> str | None:
        """The folder under `~/.claude/skills/synced/` of the signed-in claude.ai account, None when none is named."""
        return claude_synced_account_folder(self._run)

    def enabled_plugins(self, project_root: Path) -> dict[str, bool]:
        """Each plugin id the settings files turn on or off, the highest source that names an id deciding it."""
        return enabled_plugins(project_root, self._run.rules_root())

    def claude_cleanup_period_days(self, project_root: Path | None) -> int | None:
        """Days Claude Code keeps a session, None when no settings file sets a positive whole number."""
        return claude_cleanup_period_days(project_root, self._run.rules_root())

    def hooks_switch(self, project_root: Path) -> Callable[[Path], Path | None]:
        """For a session in `project_root`, a function from a hook's file to the settings file turning it off."""
        return hooks_switch(project_root, self._run.rules_root())

    def claude_settings_files(self, project_root: Path) -> tuple[Path, ...]:
        """Claude Code's settings files that exist for a session in `project_root`, lowest precedence first."""
        return claude_settings_files(project_root, self._run.rules_root())

    def mcp_config_files(self, project_root: Path, plugins: Sequence[tuple[str, Path]]) -> tuple[Path, ...]:
        """The files the MCP declaration readers read for a session in `project_root`, existing or not."""
        return mcp_config_files(project_root, plugins, self._run.rules_root())

    def mcp_declarations(self, project_root: Path, plugins: Sequence[tuple[str, Path]]) -> tuple[McpDeclaration, ...]:
        """Every MCP server the configuration declares for a session in `project_root`."""
        return mcp_declarations(project_root, plugins, self._run.rules_root())

    def mcp_turned_off(self, project_root: Path) -> frozenset[str]:
        """The servers `~/.claude.json` turns off for the project at `project_root`."""
        return mcp_turned_off(project_root, self._run.rules_root())

    def leaving_out_unreadable_cache(self) -> AbstractContextManager[list[str]]:
        """Within the block an unreadable server-managed cache is left out; each problem joins the yielded list."""
        return leaving_out_unreadable_cache()
