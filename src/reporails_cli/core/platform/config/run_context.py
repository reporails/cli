"""The run's read-once memo of what it reads from its machine: the environment, the home folder, config and
settings files, credentials, the rules root and the clock."""

from __future__ import annotations

import os
import time
from datetime import UTC, datetime
from pathlib import Path

from reporails_cli.core.platform.config.api_key import api_key_for, resolve_credential
from reporails_cli.core.platform.config.bootstrap import (
    claude_plugins_dir,
    env_flag,
    env_int,
    env_text,
    get_daemon_dir,
    get_global_cache_dir,
    get_global_config_path,
    get_global_packages_path,
    get_reporails_home,
    get_user_home,
    get_xray_log_dir,
    get_xray_pages_dir,
    offline_requested,
    parse_idle_timeout_env,
    running_in_ci,
    running_in_github_actions,
)
from reporails_cli.core.platform.config.claude_settings import ClaudeSettings
from reporails_cli.core.platform.config.config import get_rules_path, is_initialized
from reporails_cli.core.platform.config.credentials import env_tier
from reporails_cli.core.platform.config.endpoints import DEFAULT_MODEL_URL
from reporails_cli.core.platform.config.run_readers import Capabilities, ConfigPaths, RulesFolder, SettingsReads
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.discovery import DetectedAgent
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.dto.results import ConfiguredRoot, GlobalConfig, ProjectConfig
from reporails_cli.core.platform.dto.run import HomePaths, RunEnvironment
from reporails_cli.core.platform.dto.sign_in import Credential
from reporails_cli.core.platform.utils.utils import spell_home

# Seconds the mapper daemon idles before it stops when `AILS_DAEMON_IDLE_S` names none.
_DEFAULT_DAEMON_IDLE_S = 1800


class RunContext:
    """What one run reads from the user's and the project's config, memoized for the run.

    `tier()` reads `AILS_TIER` on every call; it is not memoized. `global_config()` reads
    the global file once. `project_config(root)` reads that root's project, local and global files
    once per root. `config_documents(root)` reads the same three files once per root, separately.
    `environment()`, `home()`, `rules_root()`, `rules().config(agent)`, `rules().configs()` and `claude()` read on first
    use and keep the value for the run. `credential()`, `has_api_key()` and `api_key_for(destination)` all answer from
    one credential read on first use. `capabilities()` and `paths()` read on every call. `now()` and `epoch_seconds()`
    read the clock on every call. A new instance reads everything as it is now. Building one does no I/O.
    `git_ignored`, when the entry point gives one, tells which
    project files git ignores; without it no file is read as ignored.
    """

    def __init__(self, git_ignored: GitIgnored | None = None) -> None:
        self.git_ignored = git_ignored
        self.agents: dict[Path, list[DetectedAgent]] = {}
        self.aliases: dict[Path, dict[Path, list[Path]]] = {}
        self.memory_links: dict[tuple[str, int], frozenset[str]] = {}
        self._settings = SettingsReads()
        self._environment: RunEnvironment | None = None
        self._home: HomePaths | None = None
        self._rules_root: Path | None = None
        self._rules = RulesFolder(self.rules_root)
        self._claude: ClaudeSettings | None = None
        self._credential: Credential | None = None
        self._credential_read = False

    def global_config(self) -> GlobalConfig:
        """The user's global config, read on first use."""
        return self._settings.global_config()

    def tier(self) -> str:
        """The tier the run's requests name: the `AILS_TIER` override, else the global config's, else `free`."""
        return env_tier() or self.global_config().tier or "free"

    def project_config(self, root: Path) -> ProjectConfig:
        """The merged project config of `root`, read on first use per root as spelled."""
        return self._settings.project_config(root)

    def configured_root(self, root: Path) -> ConfiguredRoot:
        """`root` with its project config, read on first use."""
        return ConfiguredRoot(root, self.project_config(root))

    def config_documents(self, root: Path) -> tuple[tuple[Path, JsonObject], ...]:
        """The project, local and global config files of `root` as `read_config_file` reads them, read on
        first use per root. Raises `ConfigUnreadableError` for a file that cannot be read."""
        return self._settings.documents(root)

    def environment(self) -> RunEnvironment:
        """The environment values the run honours, read on first use."""
        if self._environment is None:
            self._environment = RunEnvironment(
                offline=offline_requested(),
                model_offline=env_flag("AILS_MODEL_OFFLINE"),
                model_url=env_text("AILS_MODEL_URL"),
                default_model_url=DEFAULT_MODEL_URL,
                dev_mode=env_flag("AILS_DEV_MODE"),
                stage_timing=env_flag("AILS_STAGE_TIMING"),
                ascii_mode=env_flag("AILS_ASCII"),
                encode_workers=env_int("AILS_MAP_ENCODE_WORKERS"),
                ort_threads=env_int("AILS_ORT_THREADS"),
                daemon_idle_s=parse_idle_timeout_env("AILS_DAEMON_IDLE_S", _DEFAULT_DAEMON_IDLE_S),
                in_ci=running_in_ci(),
                in_github_actions=running_in_github_actions(),
            )
        return self._environment

    def env_text(self, var_name: str) -> str:
        """The value of the environment variable `var_name` with surrounding spaces removed ("" when unset), for a
        variable whose name is data. Read on every call; a variable the run always honours is a field of
        `environment()`."""
        return env_text(var_name)

    def home(self) -> HomePaths:
        """The user's home folder and the folders the run keeps files under, read on first use."""
        if self._home is None:
            user_home = get_user_home()
            self._home = HomePaths(
                user_home=user_home,
                reporails_home=get_reporails_home(),
                cache_dir=get_global_cache_dir(),
                daemon_dir=get_daemon_dir(),
                packages_dir=get_global_packages_path(),
                xray_log_dir=get_xray_log_dir(),
                xray_pages_dir=get_xray_pages_dir(),
                claude_plugins_dir=claude_plugins_dir(),
                global_config_path=get_global_config_path(),
                user_home_spellings=spell_home(user_home),
            )
        return self._home

    def expand_user(self, text: str) -> str:
        """`text` with a leading `~` or `~user` written out as the machine's home folder; read on every call."""
        return os.path.expanduser(text)

    def rules_root(self) -> Path:
        """The rules folder: the global config's `framework_path`, else the bundled one; read on first use."""
        if self._rules_root is None:
            self._rules_root = get_rules_path()
        return self._rules_root

    def rules(self) -> RulesFolder:
        """The rules folder and the agent configs under it."""
        return self._rules

    def paths(self) -> ConfigPaths:
        """Where the project's config and record files live."""
        return ConfigPaths()

    def capabilities(self) -> Capabilities:
        """The bundled capability data."""
        return Capabilities()

    def is_initialized(self) -> bool:
        """Whether rules are available (installed, config override or bundled). Read on every call."""
        return is_initialized()

    def claude(self) -> ClaudeSettings:
        """Claude Code's settings readers for this run: one instance, built on first use."""
        if self._claude is None:
            self._claude = ClaudeSettings(self)
        return self._claude

    def credential(self) -> Credential | None:
        """The credential in effect (the `AILS_API_KEY` override or the stored sign-in), None when none; read on
        first use and kept for the run."""
        if not self._credential_read:
            self._credential = resolve_credential()
            self._credential_read = True
        return self._credential

    def has_api_key(self) -> bool:
        """Whether an API key is available, as read on first use."""
        return self.credential() is not None

    def api_key_for(self, destination: str) -> str:
        """The key to send to `destination`, "" when there is no credential.

        Raises `CredentialNotSentError` when the credential may not go there.
        """
        return api_key_for(destination, self.credential())

    def now(self) -> datetime:
        """The current time, timezone-aware UTC."""
        return datetime.now(UTC)

    def epoch_seconds(self) -> float:
        """The current time as seconds since the epoch."""
        return time.time()
