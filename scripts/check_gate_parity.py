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


LANE_LAUNCH = re.compile(r"^\(\s*lane\s+(\S+)\s+([^)]*?)\s*\)")


def _code_lines(path: Path) -> list[str]:
    """A script's lines, comment lines dropped so a comment never counts as a run."""
    return [ln for ln in path.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#")]


def _leg_function(leg: str) -> str:
    return f"leg_{leg.replace('-', '_')}"


def _leg_body(lines: list[str], leg: str) -> list[str] | None:
    """The body of `leg_<name>() {` up to the closing `}` at column 0; None when the function is absent."""
    header = f"{_leg_function(leg)}() {{"
    for start, line in enumerate(lines):
        if line.rstrip() == header:
            end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("}")), len(lines))
            return lines[start + 1 : end]
    return None


def gate_text_and_problems(root: Path) -> tuple[str, list[str]]:
    """The code of every leg a gate lane launches, and the shape problems that stop the gate being read.

    Only a leg named on a `( lane lane-N <leg> ... )` launch line counts. A script that launches no lane, or a
    lane naming a leg with no `leg_<name>` function, is a problem. `pre-release-check.sh` counts only when a
    launched leg body invokes it.
    """
    gate_script, release_script = GATE_SCRIPTS
    lines = _code_lines(root / gate_script)
    legs = [leg for ln in lines if (launch := LANE_LAUNCH.match(ln)) for leg in launch.group(2).split()]
    problems = [] if legs else [f"{gate_script}: no lane launch line"]
    body: list[str] = []
    for leg in legs:
        leg_lines = _leg_body(lines, leg)
        if leg_lines is None:
            problems.append(f"{gate_script}: lane names leg '{leg}' with no {_leg_function(leg)} function")
        else:
            body += leg_lines
    if any(Path(release_script).name in ln for ln in body):
        body += _code_lines(root / release_script)
    return "\n".join(body), problems


def gate_text(root: Path) -> str:
    """The code a launched gate leg runs."""
    return gate_text_and_problems(root)[0]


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
    """Each gate shape problem, then each CI check, as `<workflow>: <check>`, that the launched gate legs do not run."""
    text, missing = gate_text_and_problems(root)
    for path, jobs in WORKFLOWS:
        workflow: Workflow = yaml.safe_load((root / path).read_text(encoding="utf-8"))
        checks = dict.fromkeys(ci_checks(workflow, jobs))
        missing += [f"{path}: {check}" for check in checks if not gate_runs(check, text)]
    return missing


def main(argv: list[str]) -> int:
    root = Path(argv[0]).resolve() if argv else ROOT
    missing = missing_checks(root)
    for item in missing:
        print(f"release gate parity failure: {item}", file=sys.stderr)
    if missing:
        print(f"{len(missing)} parity failure(s) in release-gates.sh / pre-release-check.sh", file=sys.stderr)
        return 1
    print("release gate runs every CI QA check")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
