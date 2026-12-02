"""Tests for stopwords vocabulary extraction and sync."""

from __future__ import annotations

from pathlib import Path

import yaml


# ── decompose / recompose ────────────────────────────────────────────


# ── _strip_flags / _split_alternation / is_guard ─────────────────────


# ── extract_vocab ────────────────────────────────────────────────────


class TestExtractVocab:
    def _write_checks(self, rule_dir: Path, checks: list[dict]) -> None:
        checks_path = rule_dir / "checks.yml"
        checks_path.write_text(yaml.dump({"checks": checks}), encoding="utf-8")


# ── sync_vocab ───────────────────────────────────────────────────────


class TestSyncVocab:
    def _setup_rule(
        self,
        rule_dir: Path,
        checks: list[dict],
        vocab: dict,
    ) -> None:
        (rule_dir / "checks.yml").write_text(yaml.dump({"checks": checks}), encoding="utf-8")
        (rule_dir / "vocab.yml").write_text(
            yaml.dump(vocab, default_flow_style=False, sort_keys=False),
            encoding="utf-8",
        )

    def _read_checks(self, rule_dir: Path) -> list[dict]:
        data = yaml.safe_load((rule_dir / "checks.yml").read_text(encoding="utf-8"))
        return data.get("checks", [])


# ── Round-trip: extract → sync ──────────────────────────────────────
