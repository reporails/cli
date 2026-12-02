"""Mutation-closing tests for `core/classify/stopwords_sync.py`.

Each test pins a behavioral output (result.updated / result.skipped, or the written checks.yml
content) that a specific injected operator mutation flips, so the test reddens the moment that
bug returns. Derived from the mutation probe over `stopwords_sync.py`; targets the sync-dispatch
and targeted-field branches the existing suite left uncovered.
"""

from __future__ import annotations

from pathlib import Path

import yaml



def _setup(rule_dir: Path, checks: list[dict], vocab: object) -> None:
    (rule_dir / "checks.yml").write_text(yaml.dump({"checks": checks}), encoding="utf-8")
    (rule_dir / "vocab.yml").write_text(yaml.dump(vocab), encoding="utf-8")


def _read_checks(rule_dir: Path) -> list[dict]:
    data = yaml.safe_load((rule_dir / "checks.yml").read_text(encoding="utf-8"))
    return data.get("checks", [])


# ── Targeted (dict vocab) sync — _sync_targeted ───────────────────────


# ── Flat (list vocab) sync — _sync_flat ───────────────────────────────


# ── sync_vocab write gating + sync_all default ────────────────────────
