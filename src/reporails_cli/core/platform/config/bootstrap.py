"""Path helpers for the reporails home directory."""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from functools import cache
from pathlib import Path

from reporails_cli.core.platform.contract.errors import ConfigUnreadableError


def env_text(var_name: str) -> str:
    """The env var's value with surrounding spaces removed ("" when unset)."""
    return os.environ.get(var_name, "").strip()


def env_int(var_name: str) -> int | None:
    """The env var as an integer; None when unset, blank or not an integer."""
    raw = env_text(var_name)
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def running_in_github_actions() -> bool:
    """True when the process runs under GitHub Actions."""
    return os.environ.get("GITHUB_ACTIONS") == "true"


def running_in_ci() -> bool:
    """True when the process runs under a CI system."""
    return running_in_github_actions() or any(env_text(var) for var in ("CI", "GITLAB_CI", "JENKINS_URL", "CIRCLECI"))


def environment_without(names: Iterable[str]) -> dict[str, str]:
    """The process environment minus the named variables."""
    dropped = set(names)
    return {key: value for key, value in os.environ.items() if key not in dropped}


def env_flag(var_name: str) -> bool:
    """True when the env var is set to anything but blank, 0, false, no or off (case and spaces ignored)."""
    return env_text(var_name).lower() not in ("", "0", "false", "no", "off")


def offline_requested() -> bool:
    """True when the caller asked for local checks only (`AILS_OFFLINE`)."""
    return env_flag("AILS_OFFLINE")


@contextmanager
def run_offline(enabled: bool) -> Iterator[None]:
    """Hold `AILS_OFFLINE` on for the block when `enabled` (`--offline`), then put the variable back as it was."""
    if not enabled:
        yield
        return
    previous = os.environ.get("AILS_OFFLINE")
    os.environ["AILS_OFFLINE"] = "1"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("AILS_OFFLINE", None)
        else:
            os.environ["AILS_OFFLINE"] = previous


def drop_run_offline() -> None:
    """Remove `AILS_OFFLINE` from this process: a mapper daemon serves later runs, online ones included."""
    if "AILS_OFFLINE" in os.environ:
        del os.environ["AILS_OFFLINE"]


@cache
def consume_npm_launch() -> bool:
    """Whether the npm package started this process; the first call reads and clears the launch variable."""
    return os.environ.pop("AILS_LAUNCHER", "").strip() == "npm"


def parse_idle_timeout_env(var_name: str, default_s: int) -> int | None:
    """Parse an idle-timeout env var (seconds): unset/blank/non-numeric → default,
    a positive int → that value, 0 or negative → None (idle shutdown disabled)."""
    value = env_int(var_name)
    if value is None:
        return default_s
    return value if value > 0 else None


# Constants
REPORAILS_HOME = Path.home() / ".reporails"


def get_user_home() -> Path:
    """The user's home folder."""
    return Path.home()


def get_reporails_home() -> Path:
    """Get ~/.reporails directory."""
    return REPORAILS_HOME


def get_daemon_dir() -> Path:
    """Get ~/.reporails/daemon/ — global daemon socket and PID."""
    return REPORAILS_HOME / "daemon"


def get_xray_log_dir() -> Path:
    """Get ~/.reporails/xray/ — per-session event logs of the context x-ray."""
    return REPORAILS_HOME / "xray"


def get_xray_pages_dir() -> Path:
    """Get ~/.reporails/xray-pages/ — one record per project of the x-ray page running for it."""
    return REPORAILS_HOME / "xray-pages"


def claude_plugins_dir() -> Path:
    """Claude Code's plugins folder: `CLAUDE_CODE_PLUGIN_CACHE_DIR` when set, else `~/.claude/plugins/`."""
    override = env_text("CLAUDE_CODE_PLUGIN_CACHE_DIR")
    return Path(override).expanduser() if override else Path.home() / ".claude" / "plugins"


def get_global_cache_dir() -> Path:
    """Get ~/.reporails/cache/ — shared map-cache location."""
    return REPORAILS_HOME / "cache"


def get_global_packages_path() -> Path:
    """Get path to global packages directory (~/.reporails/packages/)."""
    return get_reporails_home() / "packages"


def get_global_config_path() -> Path:
    """Get path to global config file (~/.reporails/config.yml)."""
    return get_reporails_home() / "config.yml"


def get_project_config_path(project_root: Path) -> Path:
    """Get path to the project config file (<root>/.ails/config.yml)."""
    return project_root / ".ails" / "config.yml"


def get_heal_record_path(project_root: Path) -> Path:
    """Get path to the project's heal record (<root>/.ails/reports/heal-latest.json)."""
    return project_root / ".ails" / "reports" / "heal-latest.json"


def get_local_config_path(project_root: Path) -> Path:
    """Get path to the project's personal override file (<root>/.ails/config.local.yml)."""
    return project_root / ".ails" / "config.local.yml"


def get_package_paths(project_root: Path, packages: list[str]) -> list[Path]:
    """Resolve package names to directories.

    Checks project-local (.ails/packages/<name>) first, then falls back
    to global (~/.reporails/packages/<name>). Project-local overrides global
    for the same package name. A package found in neither raises ConfigUnreadableError.

    Args:
        project_root: Root directory of the project
        packages: List of package names

    Returns:
        List of existing package directory paths

    Raises:
        ConfigUnreadableError: a listed package is in neither folder
    """
    global_base = get_global_packages_path()
    paths: list[Path] = []
    for name in packages:
        # Project-local takes priority
        local_dir = project_root / ".ails" / "packages" / name
        if local_dir.is_dir():
            paths.append(local_dir)
            continue
        # Fall back to global
        global_dir = global_base / name
        if global_dir.is_dir():
            paths.append(global_dir)
            continue
        raise ConfigUnreadableError(f"packages: rule package '{name}' not found in {local_dir} or {global_dir}")
    return paths
