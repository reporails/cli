"""Mutation-closing tests for `core/classify/stopwords_sync.py`.

Each test pins a behavioral output (result.updated / result.skipped, or the written checks.yml
content) that a specific injected operator mutation flips, so the test reddens the moment that
bug returns. Derived from the mutation probe over `stopwords_sync.py`; targets the sync-dispatch
and targeted-field branches the existing suite left uncovered.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from reporails_cli.core.classify.stopwords_sync import (
    sync_vocab,
)


def _setup(rule_dir: Path, checks: list[dict], vocab: object) -> None:
    (rule_dir / "checks.yml").write_text(yaml.dump({"checks": checks}), encoding="utf-8")
    (rule_dir / "vocab.yml").write_text(yaml.dump(vocab), encoding="utf-8")


def _read_checks(rule_dir: Path) -> list[dict]:
    data = yaml.safe_load((rule_dir / "checks.yml").read_text(encoding="utf-8"))
    return data.get("checks", [])


# ── Targeted (dict vocab) sync — _sync_targeted ───────────────────────


# ── Flat (list vocab) sync — _sync_flat ───────────────────────────────


# ── sync_vocab write gating + sync_all default ────────────────────────


class TestSyncWriteGating:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_write_when_nothing_modified(self, tmp_path: Path) -> None:
        """When terms already match, checks.yml is left byte-identical.

        Kills L160 `modified = False`: flipping it to True would rewrite
        (and reformat) the file despite no semantic change.
        """
        # Write checks.yml in flow style so a spurious rewrite (block style,
        # per the src dump args) is byte-detectable — a no-op sync must not touch it.
        (tmp_path / "checks.yml").write_text(
            yaml.dump(
                {"checks": [{"id": "X.0001.d", "type": "deterministic", "pattern-regex": "(?:a|b)"}]},
                default_flow_style=True,
            ),
            encoding="utf-8",
        )
        (tmp_path / "vocab.yml").write_text(yaml.dump({"d": ["a", "b"]}), encoding="utf-8")
        before = (tmp_path / "checks.yml").read_bytes()
        result = sync_vocab(tmp_path)
        assert result.updated == 0
        assert (tmp_path / "checks.yml").read_bytes() == before


class TestEverySkippedEntryIsNamed:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_an_entry_already_in_sync_is_silent_and_not_skipped(self, tmp_path: Path) -> None:
        check = {"id": "CORE.S.1.words", "type": "deterministic", "pattern-regex": r"\b(?:old|word)\b"}
        (tmp_path / "checks.yml").write_text(yaml.dump({"checks": [check]}), encoding="utf-8")
        (tmp_path / "vocab.yml").write_text("words: [old, word]\n", encoding="utf-8")

        result = sync_vocab(tmp_path)

        assert (result.updated, result.skipped, result.messages) == (0, 0, [])
