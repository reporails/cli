"""The run's read-once memo of what it reads from its machine: the environment, the home folder, config and
settings files, credentials, the rules root and the clock."""

from __future__ import annotations

import os
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from reporails_cli.core.platform.config.api_key import default_server_api_key, has_api_key
from reporails_cli.core.platform.config.bootstrap import (
    claude_plugins_dir,
    env_flag,
    env_int,
    env_text,
    get_daemon_dir,
    get_global_cache_dir,
    get_global_config_path,
    get_global_packages_path,
    get_heal_record_path,
    get_local_config_path,
    get_package_paths,
    get_project_config_path,
    get_reporails_home,
    get_user_home,
    get_xray_log_dir,
    get_xray_pages_dir,
    offline_requested,
    parse_idle_timeout_env,
    running_in_ci,
    running_in_github_actions,
)
from reporails_cli.core.platform.config.bundled import get_bundled_rules_path
from reporails_cli.core.platform.config.capabilities import agent_capabilities, legacy_main_files
from reporails_cli.core.platform.config.claude_settings import ClaudeSettings
from reporails_cli.core.platform.config.config import (
    agent_config_at,
    get_agent_config_path,
    get_global_config,
    get_project_config,
    get_rules_path,
    is_initialized,
    iter_agent_configs,
    read_agent_config,
    read_config_file,
)
from reporails_cli.core.platform.config.credentials import env_tier
from reporails_cli.core.platform.config.vocabulary import load_capability_vocabulary
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue
from reporails_cli.core.platform.dto.discovery import DetectedAgent
from reporails_cli.core.platform.dto.lexicon import CapabilityVocabulary
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.dto.results import AgentConfig, ConfiguredRoot, GlobalConfig, ProjectConfig
from reporails_cli.core.platform.dto.run import HomePaths, RunEnvironment

# Seconds the mapper daemon idles before it stops when `AILS_DAEMON_IDLE_S` names none.
_DEFAULT_DAEMON_IDLE_S = 1800


class RunContext:
    """What one run reads from the user's and the project's config, memoized for the run.

    `tier()` reads `AILS_TIER` on every call; it is not memoized. `global_config()` reads
    the global file once. `project_config(root)` reads that root's project, local and global files
    once per root. `config_documents(root)` reads the same three files once per root, separately.
    `environment()`, `home()`, `rules_root()`, `agent_config(agent)`, `agent_configs()`, `claude()`,
    `server_api_key()`, `capability_vocabulary()` and `has_api_key()` read on first use and keep the value for the
    run. `now()` and `epoch_seconds()` read the clock on every call. A new instance reads everything as it is now.
    Building one does no I/O. `git_ignored`, when the entry point gives one, tells which project files git ignores;
    without it no file is read as ignored.
    """

    def __init__(self, git_ignored: GitIgnored | None = None) -> None:
        self.git_ignored = git_ignored
        self._global: GlobalConfig | None = None
        self._projects: dict[Path, ProjectConfig] = {}
        self.agents: dict[Path, list[DetectedAgent]] = {}
        self.aliases: dict[Path, dict[Path, list[Path]]] = {}
        self.claude_accounts: dict[Path, str | None] = {}
        self.memory_links: dict[tuple[str, int], frozenset[str]] = {}
        self._documents: dict[Path, tuple[tuple[Path, JsonObject], ...]] = {}
        self._environment: RunEnvironment | None = None
        self._home: HomePaths | None = None
        self._rules_root: Path | None = None
        self._agent_configs_by_name: dict[str, AgentConfig] = {}
        self._all_agent_configs: tuple[tuple[Path, Mapping[str, JsonValue]], ...] | None = None
        self._claude: ClaudeSettings | None = None
        self._has_api_key: bool | None = None
        self._server_api_key: str | None = None
        self._capability_vocabulary: CapabilityVocabulary | None = None

    def global_config(self) -> GlobalConfig:
        """The user's global config, read on first use."""
        if self._global is None:
            self._global = get_global_config()
        return self._global

    def tier(self) -> str:
        """The tier the run's requests name: the `AILS_TIER` override, else the global config's, else `free`."""
        return env_tier() or self.global_config().tier or "free"

    def project_config(self, root: Path) -> ProjectConfig:
        """The merged project config of `root`, read on first use per root as spelled."""
        config = self._projects.get(root)
        if config is None:
            config = get_project_config(root)
            self._projects[root] = config
        return config

    def configured_root(self, root: Path) -> ConfiguredRoot:
        """`root` with its project config, read on first use."""
        return ConfiguredRoot(root, self.project_config(root))

    def config_documents(self, root: Path) -> tuple[tuple[Path, JsonObject], ...]:
        """The project, local and global config files of `root` as `read_config_file` reads them, read on
        first use per root. Raises `ConfigUnreadableError` for a file that cannot be read."""
        documents = self._documents.get(root)
        if documents is None:
            paths = (get_project_config_path(root), get_local_config_path(root), get_global_config_path())
            documents = tuple((path, read_config_file(path)) for path in paths)
            self._documents[root] = documents
        return documents

    def environment(self) -> RunEnvironment:
        """The environment values the run honours, read on first use."""
        if self._environment is None:
            self._environment = RunEnvironment(
                offline=offline_requested(),
                model_offline=env_flag("AILS_MODEL_OFFLINE"),
                model_url=env_text("AILS_MODEL_URL"),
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
            self._home = HomePaths(
                user_home=get_user_home(),
                reporails_home=get_reporails_home(),
                cache_dir=get_global_cache_dir(),
                daemon_dir=get_daemon_dir(),
                packages_dir=get_global_packages_path(),
                xray_log_dir=get_xray_log_dir(),
                xray_pages_dir=get_xray_pages_dir(),
                claude_plugins_dir=claude_plugins_dir(),
                global_config_path=get_global_config_path(),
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

    def bundled_rules_path(self) -> Path | None:
        """The rules folder that ships with the package, None when it is not installed. Read on every call."""
        return get_bundled_rules_path()

    def agent_config_path(self, agent: str, rules_dir: Path | None = None) -> Path:
        """The `config.yml` path of `agent` under `rules_dir`, the rules root when None. The generic agent's config
        sits in the `core` folder."""
        return get_agent_config_path(agent, self.rules_root() if rules_dir is None else rules_dir)

    def agent_config(self, agent: str) -> AgentConfig:
        """The `config.yml` of `agent` under the rules root (defaults when missing), read on first use per agent."""
        config = self._agent_configs_by_name.get(agent)
        if config is None:
            config = agent_config_at(self.agent_config_path(agent))
            self._agent_configs_by_name[agent] = config
        return config

    def agent_config_at(self, config_path: Path) -> AgentConfig:
        """The agent config in the `config.yml` at `config_path`; defaults when missing or malformed. Read on every
        call."""
        return agent_config_at(config_path)

    def read_agent_config(self, config_path: Path) -> Mapping[str, JsonValue] | None:
        """The agent `config.yml` at `config_path` as its top-level mapping, None when it cannot be read."""
        return read_agent_config(config_path)

    def agent_configs(self) -> tuple[tuple[Path, Mapping[str, JsonValue]], ...]:
        """Each readable `*/config.yml` under the rules root, in path order, as `(folder, parsed mapping)`; read on
        first use."""
        if self._all_agent_configs is None:
            self._all_agent_configs = tuple(iter_agent_configs(self.rules_root()))
        return self._all_agent_configs

    def agent_configs_under(self, rules_dir: Path) -> tuple[tuple[Path, Mapping[str, JsonValue]], ...]:
        """Each readable `*/config.yml` under `rules_dir`, in path order, as `(folder, parsed mapping)`; read on
        every call."""
        return tuple(iter_agent_configs(rules_dir))

    def is_initialized(self) -> bool:
        """Whether rules are available (installed, config override or bundled). Read on every call."""
        return is_initialized()

    def package_paths(self, project_root: Path, packages: list[str]) -> list[Path]:
        """The directories of the listed rule packages for `project_root`; raises `ConfigUnreadableError` for a
        package in neither the project's nor the global folder. Read on every call."""
        return get_package_paths(project_root, packages)

    def project_config_path(self, project_root: Path) -> Path:
        """The project config file path under `project_root`."""
        return get_project_config_path(project_root)

    def local_config_path(self, project_root: Path) -> Path:
        """The project's personal override file path under `project_root`."""
        return get_local_config_path(project_root)

    def heal_record_path(self, project_root: Path) -> Path:
        """The heal record path under `project_root`."""
        return get_heal_record_path(project_root)

    def claude(self) -> ClaudeSettings:
        """Claude Code's settings readers for this run: one instance, built on first use."""
        if self._claude is None:
            self._claude = ClaudeSettings(self)
        return self._claude

    def has_api_key(self) -> bool:
        """Whether an API key is available (the `AILS_API_KEY` override or stored credentials), read on first use."""
        if self._has_api_key is None:
            self._has_api_key = has_api_key()
        return self._has_api_key

    def server_api_key(self) -> str | None:
        """The API key for the default server, None when none applies (no key, or a non-default server); read on
        first use."""
        if self._server_api_key is None:
            self._server_api_key = default_server_api_key()
        return self._server_api_key or None

    def now(self) -> datetime:
        """The current time, timezone-aware UTC."""
        return datetime.now(UTC)

    def epoch_seconds(self) -> float:
        """The current time as seconds since the epoch."""
        return time.time()

    def capability_vocabulary(self) -> CapabilityVocabulary:
        """The bundled capability keyword vocabulary, read on first use."""
        if self._capability_vocabulary is None:
            self._capability_vocabulary = load_capability_vocabulary()
        return self._capability_vocabulary

    def agent_capabilities(self, agent: str) -> frozenset[str] | None:
        """The capability set of `agent` from the capability matrix, None when `agent` is empty or unknown."""
        return agent_capabilities(agent)

    def legacy_main_files(self) -> Mapping[str, frozenset[str]]:
        """The root instruction files the capability matrix lists for cataloged agents no agent config declares."""
        return legacy_main_files()
