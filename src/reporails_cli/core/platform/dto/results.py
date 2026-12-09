"""Result and configuration models split from models.py."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from reporails_cli.core.platform.contract.json_value import JsonValue
from reporails_cli.core.platform.dto.ruleset import Activation, CoLoad

# =============================================================================
# Feature Detection Models
# =============================================================================


@dataclass(frozen=True)
class HookEntry:
    """One hook handler found in an agent's hook config: where it fires and where it is written."""

    agent: str
    event: str
    matcher: str
    scope: str  # the scope of the agent's hooks surface the file sits in: project, local, user, plugin, managed
    file: str  # project-relative, or `~/`-relative for a file in the home folder


@dataclass
class DiscoveryFeatures:
    """What discovery found: whether the project has more than one instruction file."""

    has_multiple_instruction_files: bool = False


@dataclass
class MemoryFeatures:
    """L7 capabilities (Adaptive): memory and state persistence."""

    has_memory_dir: bool = False  # memory/state persistence directory
    has_auto_memory: bool = False  # auto-memory writes (~/.claude/projects/*/memory/)


@dataclass
class DetectedFeatures:
    """Features detected in a project for capability-gate level detection.

    Used by determine_level_from_gates() for project level assignment.
    """

    # Base existence
    has_instruction_file: bool = False

    discovery: DiscoveryFeatures = field(default_factory=DiscoveryFeatures)

    # L3 capabilities (Scoped)
    has_path_scoped_rules: bool = False  # an agent's rule files (with or without `paths:`), or nested instruction files

    # L4 capabilities (Delegated)
    has_skills_dir: bool = False  # .claude/skills/ etc. with content
    # L5 capabilities (Abstracted)
    has_subagents: bool = False  # .claude/agents/ or sub-agent definitions
    # L6 capabilities (Governed)
    hook_files: tuple[
        Path, ...
    ] = ()  # repo-scoped hook files that count toward L6: a dedicated file, or a shared one with hooks
    hooks: tuple[HookEntry, ...] = ()  # every hook found in every scope of each agent's hooks surface
    memory: MemoryFeatures = field(default_factory=MemoryFeatures)


# =============================================================================
# Configuration Models
# =============================================================================


@dataclass(frozen=True)
class HookFact:
    """One documented fact about an agent's hooks: `value` is "yes", "no" or "unconfirmed"."""

    value: str = "unconfirmed"
    source: str = ""
    fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class SubagentHooks:
    """What an agent's docs say about its hooks and the sub-agents it starts."""

    fire_in_subagents: HookFact = field(default_factory=HookFact)
    identifies_agent: HookFact = field(default_factory=HookFact)
    extension_opt_out: HookFact = field(default_factory=HookFact)


AtPathImportsValue = Literal["yes", "no"]


@dataclass(frozen=True)
class AtPathImports:
    """Whether an agent's harness loads the file an `@path` line in a loaded instruction file names."""

    value: AtPathImportsValue = "no"
    source: str = ""


@dataclass(frozen=True)
class FileTypeModel:
    """The loading model a file type declares: its properties (loading, scope, cardinality, ...) and `co_load`."""

    properties: dict[str, str | list[str]]
    co_load: CoLoad | None = None
    activation: Activation | None = None  # the activation the type declares; None when it declares none


@dataclass(frozen=True)
class AgentConfig:
    """Agent configuration from framework (agents/{agent}/config.yml)."""

    prefix: str = ""  # Uppercase namespace prefix (e.g., "CLAUDE")
    name: str = ""  # Display name (e.g., "Claude Code")
    excludes: list[str] = field(default_factory=list)
    overrides: dict[str, dict[str, JsonValue]] = field(default_factory=dict)
    subagent_hooks: SubagentHooks = field(default_factory=SubagentHooks)
    at_path_imports: AtPathImports = field(default_factory=AtPathImports)
    # Every file type the config declares, by name, each with its validated loading model.
    file_types: dict[str, FileTypeModel] = field(default_factory=dict)
    # Hook events that run before a file tool and can block it, each with the tools of Read/Edit/Write it gates.
    intercept_events: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class MapperConfig:
    """Mapper atomizer tuning knob (default = shipped behavior).

    Grouped on `ProjectConfig.mapper`. `segmentation` selects the atomizer
    boundary policy.
    """

    segmentation: str = "legacy"  # "legacy" | "structure-aware"


@dataclass(frozen=True)
class GlobalConfig:
    """Global user configuration (~/.reporails/config.yml).

    Shape parity with `ProjectConfig` lets the project config merge global
    defaults under per-project values. Project values win on per-field
    conflict; list fields extend with global entries the project didn't
    already declare; dict fields deep-merge under the project layer.
    """

    framework_path: Path | None = None  # Local override (dev)
    default_agent: str = ""
    tier: str = ""  # "free" | "pro" — overridden by AILS_TIER env var
    # Project-parity defaults: merged under `ProjectConfig` when project config
    # leaves the field empty / unset (lists extend; dicts deep-merge under).
    disabled_rules: list[str] = field(default_factory=list)
    exclude_dirs: list[str] = field(default_factory=list)
    exclude_files: list[str] = field(default_factory=list)
    rule_thresholds: dict[str, dict[str, int]] = field(default_factory=dict)
    generic_scanning: bool | None = None
    packages: list[str] = field(default_factory=list)
    agents: dict[str, dict[str, object]] = field(default_factory=dict)
    surfaces: dict[str, dict[str, object]] = field(default_factory=dict)
    segmentation: str | None = None  # "legacy" | "structure-aware"; None = no global preference


@dataclass(frozen=True)
class ProjectConfig:
    """Project-level configuration (.ails/config.yml + .ails/config.local.yml)."""

    packages: list[str] = field(default_factory=list)  # Project rule packages
    disabled_rules: list[str] = field(default_factory=list)
    exclude_dirs: list[str] = field(default_factory=list)  # Directory names to exclude
    exclude_files: list[str] = field(default_factory=list)  # File path globs (rel. to root) to exclude
    heal_exclude: list[str] = field(default_factory=list)  # File path globs (rel. to root) heal never rewrites
    default_agent: str = ""  # Default agent when --agent not specified (e.g., "claude")
    # Per-agent overrides keyed by agent id. Currently supports `fallback_filenames`
    # (additional instruction filenames Codex / others may treat as candidates).
    agents: dict[str, dict[str, object]] = field(default_factory=dict)
    # Per-surface include/exclude pattern adjustments. Keys are `<agent_id>.<file_type>`.
    # Each entry may have `include: [glob...]` and `exclude: [glob...]`.
    surfaces: dict[str, dict[str, object]] = field(default_factory=dict)
    # Per-rule threshold overrides keyed by full rule id (e.g. `CORE:S:0013`).
    # Each entry is a `{arg: value}` map applied over the rule's default check args.
    # Generic mechanism; not tied to any single rule.
    rule_thresholds: dict[str, dict[str, int]] = field(default_factory=dict)
    # When True, the classifier extends past pattern-classified files via Markdown
    # link-reachability and assigns `file_type: "generic"` to reached `.md`
    # files in the project tree. Default off — anonymous tryout sees zero
    # generic findings.
    generic_scanning: bool = False
    # Mapper atomizer tuning. `mapper.segmentation` picks the boundary policy
    # ("legacy" | "structure-aware"), defaulting to the shipped behavior.
    mapper: MapperConfig = field(default_factory=MapperConfig)


@dataclass(frozen=True)
class ConfiguredRoot:
    """A folder together with the project config read there."""

    root: Path
    config: ProjectConfig
