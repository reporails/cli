"""Fail when the local release gate skips a check that CI's QA legs run.

Reads the `run:` steps of .github/workflows/ci.yml (jobs `qa`, `model-backed`) and release-qa.yml
(job `qa`), reduces each to a named check (a step it does not recognise is reported as unknown), and
reports every check that neither scripts/release-gates.sh nor scripts/pre-release-check.sh runs.

Usage: uv run python scripts/check_gate_parity.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ((".github/workflows/ci.yml", ("qa", "model-backed")), (".github/workflows/release-qa.yml", ("qa",)))
GATE_SCRIPTS = ("scripts/release-gates.sh", "scripts/pre-release-check.sh")

# A CI check the gate may cover with a wider task: the integration run with the slow tier included.
COVERED_BY = {"poe:test_integration": ("poe:test_integration", "poe:test_integration_all")}


# Setup lines of a CI job: they install or provision, they are not a check. Any other `run:` line must be a
# recognised check below; an unrecognised one is reported as `unknown:<line>` so a new CI step never passes
# parity silently. Steps that run on manual dispatch only are skipped in `ci_checks`.
SETUP_LINES = (
    re.compile(r"^uv sync\b"),
    re.compile(r"^uv run python -c .*\b(ensure_models_present|models_present|cache_models_dir)\b"),
    re.compile(r"^ln -s\b"),
)
POE = re.compile(r"^uv run poe (\w+)$")
SCRIPT = re.compile(r"^uv run python (scripts/\S+\.py)(?:\s.*)?$")
MYPY_WIN32 = re.compile(r"^uv run mypy\b.*--platform=win32")
PYTEST_MODEL = re.compile(r"^uv run pytest\b.*requires_model")


def check_of_line(line: str) -> str | None:
    """The named check one command line is: None for a setup line, `unknown:<line>` for an unrecognised one."""
    if any(pattern.search(line) for pattern in SETUP_LINES):
        return None
    if poe := POE.match(line):
        return f"poe:{poe.group(1)}"
    if script := SCRIPT.match(line):
        return f"script:{script.group(1)}"
    if MYPY_WIN32.match(line):
        return "mypy:win32"
    if PYTEST_MODEL.match(line):
        return "pytest:model-backed"
    return f"unknown:{line}"


def checks_in_command(command: str) -> list[str]:
    """The named checks one `run:` command carries; setup lines name none, unrecognised lines are `unknown:`."""
    lines = (raw.strip() for raw in command.splitlines())
    found = (check_of_line(line) for line in lines if line and not line.startswith("#"))
    return [check for check in found if check is not None]


Workflow = dict[str, dict[str, dict[str, list[dict[str, object]]]]]


def ci_checks(workflow: Workflow, jobs: tuple[str, ...]) -> list[str]:
    """Checks of the named jobs, skipping steps that run on manual dispatch only."""
    found: list[str] = []
    for job in jobs:
        for step in workflow.get("jobs", {}).get(job, {}).get("steps", []):
            if "workflow_dispatch" in str(step.get("if", "")):
                continue
            found += checks_in_command(str(step.get("run", "")))
    return found


def gate_text(root: Path) -> str:
    """The gate scripts' code, comment lines dropped so a comment never counts as a run."""
    lines: list[str] = []
    for name in GATE_SCRIPTS:
        text = (root / name).read_text(encoding="utf-8")
        lines += [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    return "\n".join(lines)


def gate_runs(check: str, text: str) -> bool:
    """Whether the gate script text runs the check."""
    for option in COVERED_BY.get(check, (check,)):
        kind, _, name = option.partition(":")
        if kind == "poe" and re.search(rf"\bpoe {re.escape(name)}\b", text):
            return True
        if kind == "script" and name in text:
            return True
        if option == "mypy:win32" and "--platform=win32" in text:
            return True
        if option == "pytest:model-backed" and "requires_model and not slow" in text:
            return True
    return False


def missing_checks(root: Path) -> list[str]:
    """Each CI check, as `<workflow>: <check>`, that the gate does not run."""
    text = gate_text(root)
    missing: list[str] = []
    for path, jobs in WORKFLOWS:
        workflow: Workflow = yaml.safe_load((root / path).read_text(encoding="utf-8"))
        checks = dict.fromkeys(ci_checks(workflow, jobs))
        missing += [f"{path}: {check}" for check in checks if not gate_runs(check, text)]
    return missing


def main(argv: list[str]) -> int:
    root = Path(argv[0]).resolve() if argv else ROOT
    missing = missing_checks(root)
    for item in missing:
        print(f"release gate does not run CI check {item}", file=sys.stderr)
    if missing:
        print(f"{len(missing)} CI check(s) missing from release-gates.sh / pre-release-check.sh", file=sys.stderr)
        return 1
    print("release gate runs every CI QA check")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
