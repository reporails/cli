"""What is read for one agent's config under a rules folder."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from reporails_cli.core.platform.contract.json_value import JsonValue


@dataclass(frozen=True)
class AgentRead:
    """One agent's config read: where its `config.yml` is expected, the mappings its file types are read from, and
    the exclude patterns it declares."""

    agent: str
    config_path: Path
    documents: tuple[Mapping[str, JsonValue], ...]
    excludes: tuple[str, ...]
