"""The parts of a run's reads that stand as objects of their own: the rules folder and the agent configs under
it, the capability data, the config file paths and the config files read once per run."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path

from reporails_cli.core.platform.config.agent_config_reader import (
    agent_config_at,
    get_agent_config_path,
    iter_agent_configs,
    read_agent_config,
)
from reporails_cli.core.platform.config.bootstrap import (
    get_global_config_path,
    get_heal_record_path,
    get_local_config_path,
    get_package_paths,
    get_project_config_path,
)
from reporails_cli.core.platform.config.bundled import get_bundled_rules_path
from reporails_cli.core.platform.config.capabilities import agent_capabilities, legacy_main_files
from reporails_cli.core.platform.config.config import (
    get_global_config,
    get_project_config,
    read_config_file,
)
from reporails_cli.core.platform.config.vocabulary import load_capability_vocabulary
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue
from reporails_cli.core.platform.dto.agent_read import AgentRead
from reporails_cli.core.platform.dto.lexicon import CapabilityVocabulary
from reporails_cli.core.platform.dto.results import AgentConfig, GlobalConfig, ProjectConfig


class RulesFolder:
    """The agent configs under the rules folder `root` names: each value read on first use and kept, unless noted."""

    def __init__(self, root: Callable[[], Path]) -> None:
        self._root = root
        self._by_name: dict[str, AgentConfig] = {}
        self._all: tuple[tuple[Path, Mapping[str, JsonValue]], ...] | None = None

    def bundled_path(self) -> Path | None:
        """The rules folder that ships with the package, None when it is not installed. Read on every call."""
        return get_bundled_rules_path()

    def config_path(self, agent: str, rules_dir: Path | None = None) -> Path:
        """The `config.yml` path of `agent` under `rules_dir`, the rules root when None. The generic agent's config
        sits in the `core` folder."""
        return get_agent_config_path(agent, self._root() if rules_dir is None else rules_dir)

    def config(self, agent: str) -> AgentConfig:
        """The `config.yml` of `agent` under the rules root (defaults when missing), read on first use per agent."""
        config = self._by_name.get(agent)
        if config is None:
            config = agent_config_at(self.config_path(agent))
            self._by_name[agent] = config
        return config

    def config_at(self, config_path: Path) -> AgentConfig:
        """The agent config in the `config.yml` at `config_path`; defaults when missing or malformed. Read on every
        call."""
        return agent_config_at(config_path)

    def configs(self) -> tuple[tuple[Path, Mapping[str, JsonValue]], ...]:
        """Each readable `*/config.yml` under the rules root, in path order, as `(folder, parsed mapping)`."""
        if self._all is None:
            self._all = tuple(iter_agent_configs(self._root()))
        return self._all

    def configs_under(self, rules_dir: Path) -> tuple[tuple[Path, Mapping[str, JsonValue]], ...]:
        """Each readable `*/config.yml` under `rules_dir`, in path order, as `(folder, parsed mapping)`; read on
        every call."""
        return tuple(iter_agent_configs(rules_dir))

    def agent_folders(self, roots: Iterable[Path]) -> dict[Path, list[Path]]:
        """The agent folders (each holding a readable `config.yml`) under each of `roots`, in path order; read on
        every call."""
        return {root: [folder for folder, _ in self.configs_under(root)] for root in roots}

    def file_type_documents(
        self, agent: str, rules_paths: Sequence[Path] | None = None
    ) -> Iterator[Mapping[str, JsonValue]]:
        """The `config.yml` of `agent` as its top-level mapping, under each of `rules_paths` in turn and then under
        the rules root; a file that cannot be read is left out. Each file is read when the next one is asked for."""
        candidates = [path / agent / "config.yml" for path in rules_paths or ()]
        candidates.append(self.config_path(agent))
        for path in candidates:
            document = read_agent_config(path)
            if document is not None:
                yield document

    def agent_read(self, agent: str, rules_dir: Path) -> AgentRead:
        """What is read for `agent`'s config under `rules_dir`: its config path, its file-type documents (from
        `rules_dir`, then the rules root) and the excludes it declares. Read on every call."""
        config_path = self.config_path(agent, rules_dir)
        return AgentRead(
            agent=agent,
            config_path=config_path,
            documents=tuple(self.file_type_documents(agent, [rules_dir])),
            excludes=tuple(self.config_at(config_path).excludes),
        )

    def display_names(self, agents: Iterable[str]) -> dict[str, str]:
        """Each of `agents` mapped to the name its config gives it, else the agent id."""
        return {agent: self.config(agent).name or agent for agent in agents}

    def bundled_file_type_documents(self) -> Iterator[Mapping[str, JsonValue]]:
        """The top-level mapping of every readable `*/config.yml` in the rules folder that ships with the package,
        in path order; none when it is not installed."""
        rules_dir = self.bundled_path()
        if rules_dir is None:
            return
        for _, document in iter_agent_configs(rules_dir):
            yield document


class Capabilities:
    """The bundled capability data."""

    def vocabulary(self) -> CapabilityVocabulary:
        """The bundled capability keyword vocabulary."""
        return load_capability_vocabulary()

    def of_agent(self, agent: str) -> frozenset[str] | None:
        """The capability set of `agent` from the capability matrix, None when `agent` is empty or unknown."""
        return agent_capabilities(agent)

    def legacy_main_files(self) -> Mapping[str, frozenset[str]]:
        """The root instruction files the capability matrix lists for cataloged agents no agent config declares."""
        return legacy_main_files()


class ConfigPaths:
    """Where the config and record files of a project live."""

    def project_config(self, project_root: Path) -> Path:
        """The project config file path under `project_root`."""
        return get_project_config_path(project_root)

    def local_config(self, project_root: Path) -> Path:
        """The project's personal override file path under `project_root`."""
        return get_local_config_path(project_root)

    def heal_record(self, project_root: Path) -> Path:
        """The heal record path under `project_root`."""
        return get_heal_record_path(project_root)

    def packages(self, project_root: Path, packages: list[str]) -> list[Path]:
        """The directories of the listed rule packages for `project_root`; raises `ConfigUnreadableError` for a
        package in neither the project's nor the global folder. Read on every call."""
        return get_package_paths(project_root, packages)


class SettingsReads:
    """The user's global config and each project's config files, each read once and kept."""

    def __init__(self) -> None:
        self._global: GlobalConfig | None = None
        self._projects: dict[Path, ProjectConfig] = {}
        self._documents: dict[Path, tuple[tuple[Path, JsonObject], ...]] = {}

    def global_config(self) -> GlobalConfig:
        """The user's global config, read on first use."""
        if self._global is None:
            self._global = get_global_config()
        return self._global

    def project_config(self, root: Path) -> ProjectConfig:
        """The merged project config of `root`, read on first use per root as spelled."""
        config = self._projects.get(root)
        if config is None:
            config = get_project_config(root)
            self._projects[root] = config
        return config

    def documents(self, root: Path) -> tuple[tuple[Path, JsonObject], ...]:
        """The project, local and global config files of `root` as `read_config_file` reads them, read on first use
        per root. Raises `ConfigUnreadableError` for a file that cannot be read."""
        documents = self._documents.get(root)
        if documents is None:
            paths = (get_project_config_path(root), get_local_config_path(root), get_global_config_path())
            documents = tuple((path, read_config_file(path)) for path in paths)
            self._documents[root] = documents
        return documents
