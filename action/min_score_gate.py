#!/usr/bin/env python3
"""Apply the Action's `min-score` gate from the `check` step's outputs.

Reads SCORE, SERVER_STATUS, SERVER_ERROR, CONTENT_SKIPPED and INPUT_MIN_SCORE from the
environment and exits 0 (gate passes or is skipped with a warning) or 1 (gate fails).

Order: an offline run has no score to gate, so it skips with a warning first; skipped content
checks (no model) fail; an empty score from an unavailable server fails naming the reason token;
any other empty score skips with a warning; otherwise the score is compared with the threshold.
"""

from __future__ import annotations

import os
import sys

from parse_result import RESULT_OFFLINE, RESULT_SERVER_UNAVAILABLE


def gate(env: dict[str, str]) -> tuple[int, str]:
    """Return the exit code and the line to print for the gate's environment."""
    raw = env.get("SCORE", "").strip()
    server_status = env.get("SERVER_STATUS", "").strip()
    server_error = env.get("SERVER_ERROR", "").strip()
    if server_status == RESULT_OFFLINE:
        return 0, "::warning::No quality score available (offline run) — skipping min-score gate"
    if env.get("CONTENT_SKIPPED", "").strip() == "true":
        return 1, "::error::Quality gate cannot run: content checks were skipped (no model)"
    if not raw:
        if server_status == RESULT_SERVER_UNAVAILABLE:
            token = server_error or "unknown"
            return 1, f"::error::Quality gate cannot run: diagnostics server unavailable ({token})"
        return 0, "::warning::No quality score available — skipping min-score gate"
    score = float(raw)
    threshold = float(env["INPUT_MIN_SCORE"])
    if score < threshold:
        return 1, f"::error::Quality {score:.1f} is below minimum threshold {threshold:.1f}"
    return 0, f"Quality {score:.1f} meets minimum threshold {threshold:.1f}"


def main() -> None:
    code, line = gate(dict(os.environ))
    print(line)
    sys.exit(code)


if __name__ == "__main__":
    main()
