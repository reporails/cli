"""The values of Claude Code's `instructionFiles` setting, and the groups of them that share a behavior."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal, get_args

ClaudeInstructionMode = Literal["claude-md-or-agents-md", "claude-md-and-agents-md", "claude-md", "managed-only"]

MODE_CLAUDE_MD_OR_AGENTS_MD: Final = "claude-md-or-agents-md"
MODE_CLAUDE_MD_AND_AGENTS_MD: Final = "claude-md-and-agents-md"
MODE_CLAUDE_MD: Final = "claude-md"
MODE_MANAGED_ONLY: Final = "managed-only"

# Each value as written in a settings file, for checking a string read from one.
CLAUDE_INSTRUCTION_MODES: Final[Mapping[str, ClaudeInstructionMode]] = MappingProxyType(
    {mode: mode for mode in get_args(ClaudeInstructionMode)}
)

# Modes under which Claude Code reads no AGENTS.md at all.
MODES_WITHOUT_AGENTS_MD: Final[frozenset[ClaudeInstructionMode]] = frozenset({MODE_CLAUDE_MD, MODE_MANAGED_ONLY})

# Modes under which Claude Code leaves out every project, local and user `CLAUDE.md` and rules file
# that loads at launch, keeping the managed `CLAUDE.md` and everything that loads on demand.
MODES_WITHOUT_LAUNCH_INSTRUCTIONS: Final[frozenset[ClaudeInstructionMode]] = frozenset({MODE_MANAGED_ONLY})

# The file types of Claude's `CLAUDE.md` and rules files, the ones those modes switch off at launch.
LAUNCH_INSTRUCTION_FILE_TYPES: Final = frozenset({"main", "override", "rules"})
