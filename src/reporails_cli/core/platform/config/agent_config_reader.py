"""Agent config files — finds, lists and reads an agent's `config.yml` into the agent model."""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import get_args

import yaml

from reporails_cli.core.platform.config.config import get_rules_path
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.core.platform.contract.json_value import (
    JsonValue,
    as_object,
    as_str,
    str_list,
)
from reporails_cli.core.platform.dto.results import (
    AgentConfig,
    AtPathImports,
    AtPathImportsValue,
    FileTypeModel,
    HookFact,
    SubagentHooks,
)
from reporails_cli.core.platform.dto.ruleset import Activation, CoLoad
from reporails_cli.core.platform.policy.matching import extract_properties
from reporails_cli.core.platform.utils.utils import (
    load_yaml_file,
    unreadable_file_problem,
    value_reading,
)

logger = logging.getLogger(__name__)


def get_agent_config_path(agent: str, rules_root: Path | None = None) -> Path:
    """Get path to agent config file under ``rules_root`` (default rules path when None).

    The generic agent's config lives in core/ (not a separate directory).
    """
    dir_name = "core" if agent == "generic" else agent
    return (rules_root if rules_root is not None else get_rules_path()) / dir_name / "config.yml"


def iter_agent_configs(rules_dir: Path) -> Iterator[tuple[Path, Mapping[str, JsonValue]]]:
    """Each readable `*/config.yml` under `rules_dir`, in path order, as `(folder, parsed mapping)`.

    A config that `read_agent_config` cannot read is skipped.
    """
    for config_path in sorted(rules_dir.glob("*/config.yml")):
        data = read_agent_config(config_path)
        if data is not None:
            yield config_path.parent, data


def agent_config_at(config_path: Path) -> AgentConfig:
    """The agent config in the `config.yml` at `config_path`, uncached; defaults when missing or malformed.

    Raises ConfigUnreadableError for an `at_path_imports` entry that is not "yes" or "no"."""

    data = read_agent_config(config_path)
    if data is None:
        return AgentConfig()
    return AgentConfig(
        prefix=as_str(data.get("prefix", "")),
        name=as_str(data.get("name", "")),
        excludes=str_list(data.get("excludes", [])),
        overrides={key: as_object(val) for key, val in as_object(data.get("overrides", {})).items()},
        subagent_hooks=_subagent_hooks(data.get("subagent_hooks")),
        at_path_imports=_at_path_imports(config_path, data.get("at_path_imports")),
        file_types=_file_type_models(config_path, data.get("file_types")),
        intercept_events=_intercept_events(data.get("intercept_events")),
    )


def _file_type_models(config_path: Path, raw: JsonValue | None) -> dict[str, FileTypeModel]:
    """The loading model each `file_types` entry declares: its declared properties and `co_load`.

    Raises ConfigUnreadableError naming the file, the file type, the key and the allowed values when a `co_load`
    or `activation` is not one of them."""
    if not isinstance(raw, dict):
        return {}
    return {
        name: FileTypeModel(
            properties=extract_properties(spec),
            co_load=_closed_value(config_path, name, "co_load", spec.get("co_load"), get_args(CoLoad)),
            activation=_closed_value(config_path, name, "activation", spec.get("activation"), get_args(Activation)),
        )
        for name, spec in raw.items()
        if isinstance(spec, dict)
    }


def _closed_value[T: str](
    config_path: Path, name: str, key: str, given: JsonValue | None, allowed: tuple[T, ...]
) -> T | None:
    """The member of `allowed` a file type's closed-set `key` holds, None when it is not set.

    Raises ConfigUnreadableError naming the file, `file_types.<name>.<key>`, the value and the allowed values."""
    if given is None:
        return None
    for member in allowed:
        if member == given:
            return member
    raise ConfigUnreadableError(
        f"{config_path}: file_types.{name}.{key} {value_reading(given)}; it must be one of {', '.join(allowed)}"
    )


@lru_cache(maxsize=32)
def _parse_agent_config(path_text: str, mtime_ns: int, size: int) -> tuple[Mapping[str, JsonValue] | None, str]:
    """Parse the `config.yml` at `path_text` once per file identity; a changed file is parsed again.

    Returns the top-level mapping and an empty problem, or None and what is wrong with the file.
    """
    del mtime_ns, size  # part of the cache key only
    try:
        data = load_yaml_file(Path(path_text))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return None, unreadable_file_problem(exc)
    if not data:
        return None, "is empty"
    if not isinstance(data, dict):
        return None, "is not a mapping"
    return MappingProxyType(data), ""


def read_agent_config(config_path: Path) -> Mapping[str, JsonValue] | None:
    """Read an agent `config.yml` as its top-level mapping, which cannot be modified.

    An absent file reads as None. A file that cannot be read, is not UTF-8, is not valid YAML, is
    empty or is not a mapping is logged as a warning on each read and also reads as None.
    An unchanged file is not parsed again; an edited one is read again.
    """
    if not config_path.exists():
        return None
    try:
        stat = config_path.stat()
    except OSError as exc:
        data, problem = None, unreadable_file_problem(exc)
    else:
        data, problem = _parse_agent_config(str(config_path), stat.st_mtime_ns, stat.st_size)
    if data is None:
        logger.warning("Skipping agent config %s: %s", config_path, problem)
    return data


def _hook_fact(raw: object) -> HookFact:
    """One `subagent_hooks` fact; a missing or malformed one reads as `unconfirmed`."""

    if not isinstance(raw, dict):
        return HookFact()
    value = str(raw.get("value", "unconfirmed"))
    fields = raw.get("fields")
    return HookFact(
        value="yes" if value == "yes" else "no" if value == "no" else "unconfirmed",
        source=str(raw.get("source", "")),
        fields=tuple(str(f) for f in fields) if isinstance(fields, list) else (),
    )


def _intercept_events(raw: object) -> dict[str, tuple[str, ...]]:
    """The optional top-level `intercept_events:` key: event name to the file tools it gates."""
    if not isinstance(raw, dict):
        return {}
    return {str(event): tuple(str(tool) for tool in tools) for event, tools in raw.items() if isinstance(tools, list)}


def _at_path_imports(config_path: Path, raw: JsonValue | None) -> AtPathImports:
    """The optional top-level `at_path_imports:` key; an absent one reads as "no".

    Raises ConfigUnreadableError naming the file when the key is not a mapping or its `value`
    is anything but the text "yes" or "no".
    """
    if raw is None:
        return AtPathImports()
    if not isinstance(raw, dict):
        raise ConfigUnreadableError(f"{config_path}: at_path_imports must be a mapping")
    given = raw.get("value")
    value: AtPathImportsValue
    if given == "yes":
        value = "yes"
    elif given == "no":
        value = "no"
    else:
        raise ConfigUnreadableError(
            f'{config_path}: at_path_imports.value {value_reading(given)}; it must be "yes" or "no", quoted'
        )
    return AtPathImports(value=value, source=str(raw.get("source", "")))


def _subagent_hooks(raw: object) -> SubagentHooks:
    """The optional top-level `subagent_hooks:` key of an agent's config.yml."""

    facts = raw if isinstance(raw, dict) else {}
    return SubagentHooks(
        fire_in_subagents=_hook_fact(facts.get("fire_in_subagents")),
        identifies_agent=_hook_fact(facts.get("identifies_agent")),
        extension_opt_out=_hook_fact(facts.get("extension_opt_out")),
    )
