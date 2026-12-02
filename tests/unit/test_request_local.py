"""Tests for the local findings shipped to the scoring server.

Rules that run client-side reach the server as one entry per reported finding — rule, file,
line (0 for a whole-file finding), severity and check id. These tests cover which findings are
sent, the keys on the wire, and which entries survive the per-request bound.
"""

from __future__ import annotations



from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.policy.local_entries import local_entries


def _finding(rule: str, severity: str = "error", file: str = "a.md", line: int = 1, check: str = "") -> FindingItem:
    return FindingItem(file=file, line=line, severity=severity, rule=rule, message="m", check_id=check)


def _entries(findings: list[FindingItem], file_level: frozenset[str] = frozenset()) -> list[tuple]:
    return [
        (e.rule, e.file, e.line)
        for e in local_entries(findings, file_level, frozenset(f.rule for f in findings), lambda rel: f"/p/{rel}")
    ]
