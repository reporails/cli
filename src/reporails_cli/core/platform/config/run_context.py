"""The run's read-once memo of what it reads from the user's and the project's config."""

from __future__ import annotations

from pathlib import Path

from reporails_cli.core.platform.config.bootstrap import (
    get_global_config_path,
    get_local_config_path,
    get_project_config_path,
)
from reporails_cli.core.platform.config.config import get_global_config, get_project_config, read_config_file
from reporails_cli.core.platform.config.credentials import env_tier
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.discovery import DetectedAgent
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.dto.results import ConfiguredRoot, GlobalConfig, ProjectConfig


class RunContext:
    """What one run reads from the user's and the project's config, memoized for the run.

    `tier()` reads `AILS_TIER` on every call; it is not memoized. `global_config()` reads
    the global file once. `project_config(root)` reads that root's project, local and global files
    once per root. `config_documents(root)` reads the same three files once per root, separately.
    A new instance reads the files as they are now. Building one does no I/O. `git_ignored`, when the entry point
    gives one, tells which project files git ignores; without it no file is read as ignored.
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
