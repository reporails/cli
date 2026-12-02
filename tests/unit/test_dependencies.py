"""A finding is dropped where a rule it depends on already reports."""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.dto.models import LocalFinding

pytestmark = [pytest.mark.unit, pytest.mark.subsys_lint]


def _f(rule: str, file: str = "a.md", line: int = 1, check: str = "c") -> LocalFinding:
    return LocalFinding(file, line, "warning", rule, "m", check_id=check)
