"""`ails check` reads each rule's `checks.yml` once, however many files the rule's checks run over."""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path
from types import ModuleType

import pytest

from reporails_cli.core.platform.rules import registry


def _count_reads(monkeypatch: pytest.MonkeyPatch) -> Counter[Path]:
    """Count every `read_checks_document` call, through whichever module's name for it a caller holds."""
    reads: Counter[Path] = Counter()
    real = registry.read_checks_document

    def counting(yml_path: Path) -> object:
        reads[yml_path] += 1
        return real(yml_path)

    for module in list(sys.modules.values()):
        if isinstance(module, ModuleType) and getattr(module, "read_checks_document", None) is real:
            monkeypatch.setattr(module, "read_checks_document", counting)
    return reads
