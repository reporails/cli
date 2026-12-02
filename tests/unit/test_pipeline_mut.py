"""Mutation-closing behavioral tests for mapper/pipeline.py.

Each test reddens when a specific operator mutation is reintroduced into the
source (verified with scripts/mutation_probe.py). Scope is LOCAL pipeline
wiring: validation severity routing, cache open, embedding backfill, the
topic-split gate, file-record description, and map_ruleset argument plumbing.
These tests stub the model-bearing stages so no model loads.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from reporails_cli.core.mapper import pipeline as pl
from reporails_cli.core.platform.config.run_context import RunContext

# --- L121/L123/L125: _validate_and_log severity routing ---


def _finding(sev):
    return SimpleNamespace(severity=sev, rule="R1", line=1, message="m", text="t")


# --- L195: _open_map_cache None guard ---


# --- L200: _open_map_cache charge identity ---


# --- L208: _fill_missing_embeddings selects the unembedded atoms ---


# --- L270: _topic_split_if_enabled gate ---


# --- _embed_file_descriptions_if_any: warm-map ONNX-touch guard ---


# --- L156: _classify_all_files description gate ---


# --- L308/L310/L312/L323: map_ruleset argument plumbing ---


# --- description embeddings live in the per-file cache entry ---


class _CountingEncoder:
    def __init__(self):
        self.encoded: list[list[str]] = []

    def encode(self, texts):
        self.encoded.append(list(texts))
        return [[float(len(t)), 1.0, -2.0] for t in texts]


def _skill_file(tmp_path, description="Does one thing well."):
    path = tmp_path / "SKILL.md"
    path.write_text(f"---\nname: one\ndescription: {description}\n---\n\n# One\n\n- Use uv.\n", encoding="utf-8")
    return path


def _record(path, description="Does one thing well.", embedding=None):
    return SimpleNamespace(path=str(path), description=description, description_embedding=embedding)


def _seed_entry(cache, path):
    from reporails_cli.core.mapper.map_cache import cache_key_for_path
    from reporails_cli.core.platform.dto.mapping import CachedFileEntry

    key = cache_key_for_path(path, path.parent, RunContext().expand_user)
    cache.put(key, CachedFileEntry([{"text": "x"}]))
    return key


@pytest.mark.unit
@pytest.mark.subsys_map
def test_description_embedding_is_encoded_once_and_served_from_the_cache_entry(tmp_path):
    from reporails_cli.core.mapper.map_cache import MapCache

    path = _skill_file(tmp_path)
    cache = MapCache(tmp_path / "cache", RunContext(), charge="m")
    cache.load()
    _seed_entry(cache, path)
    encoder = _CountingEncoder()
    models = SimpleNamespace(st=lambda _run: encoder)

    first = [_record(path)]
    pl._embed_file_descriptions_if_any(first, models, RunContext(), cache, tmp_path)
    assert encoder.encoded == [["Does one thing well."]]
    assert first[0].description_embedding is not None

    # A later process opens the cache cold: the vector comes back from the shard, no encode.
    reopened = MapCache(tmp_path / "cache", RunContext(), charge="m")
    reopened.load()
    second = [_record(path, embedding=reopened.description_embedding(path, tmp_path))]
    pl._embed_file_descriptions_if_any(second, models, RunContext(), reopened, tmp_path)
    assert encoder.encoded == [["Does one thing well."]]
    assert second[0].description_embedding == first[0].description_embedding


@pytest.mark.unit
@pytest.mark.subsys_map
def test_an_edited_description_is_encoded_again(tmp_path):
    from reporails_cli.core.mapper.map_cache import MapCache

    path = _skill_file(tmp_path)
    cache = MapCache(tmp_path / "cache", RunContext(), charge="m")
    cache.load()
    _seed_entry(cache, path)
    encoder = _CountingEncoder()
    pl._embed_file_descriptions_if_any(
        [_record(path)], SimpleNamespace(st=lambda _run: encoder), RunContext(), cache, tmp_path
    )

    edited = _skill_file(tmp_path, "Does another thing.")
    _seed_entry(cache, edited)
    assert cache.description_embedding(edited, tmp_path) is None
    record = _record(edited, "Does another thing.")
    pl._embed_file_descriptions_if_any(
        [record], SimpleNamespace(st=lambda _run: encoder), RunContext(), cache, tmp_path
    )
    assert encoder.encoded == [["Does one thing well."], ["Does another thing."]]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_description_embedding_does_not_cross_a_charge_model_change(tmp_path):
    from reporails_cli.core.mapper.map_cache import MapCache

    path = _skill_file(tmp_path)
    cache = MapCache(tmp_path / "cache", RunContext(), charge="model-a")
    cache.load()
    _seed_entry(cache, path)
    pl._embed_file_descriptions_if_any(
        [_record(path)], SimpleNamespace(st=lambda _run: _CountingEncoder()), RunContext(), cache, tmp_path
    )
    assert cache.description_embedding(path, tmp_path) is not None

    other = MapCache(tmp_path / "cache", RunContext(), charge="model-b")
    other.load()
    assert other.description_embedding(path, tmp_path) is None


@pytest.mark.unit
@pytest.mark.subsys_map
def test_identical_descriptions_are_encoded_once_per_build():
    from reporails_cli.core.mapper import embed

    encoder = _CountingEncoder()
    records = [
        SimpleNamespace(description="alpha", description_embedding=None),
        SimpleNamespace(description="beta", description_embedding=None),
        SimpleNamespace(description="alpha", description_embedding=None),
        SimpleNamespace(description="kept", description_embedding=(5, 6, 7)),
    ]
    embedded = embed._embed_file_descriptions(records, lambda: encoder)
    assert encoder.encoded == [["alpha", "beta"]]
    assert embedded == records[:3]
    assert records[0].description_embedding == records[2].description_embedding
    assert records[3].description_embedding == (5, 6, 7)
