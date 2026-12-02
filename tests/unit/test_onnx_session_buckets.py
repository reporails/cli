"""Model-free tests for bucket planning, feed building and bucket forward trimming."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any


from reporails_cli.core.mapper.onnx_session import _OnnxEncoderSession


class _FakeTokenizer:
    """Whitespace tokenizer: one token per word, id = word length, offsets = word spans."""

    def __init__(self, pad_to: int | None = None) -> None:
        self.batch_sizes: list[int] = []
        self.pad_to = pad_to

    def _one(self, text: str) -> Any:
        ids, offsets, pos = [], [], 0
        for w in text.split():
            start = text.index(w, pos)
            pos = start + len(w)
            ids.append(len(w))
            offsets.append((start, pos))
        mask = [1] * len(ids)
        if self.pad_to is not None:
            while len(ids) < self.pad_to:
                ids.append(0)
                offsets.append((0, 0))
                mask.append(0)
        return SimpleNamespace(ids=ids, offsets=offsets, attention_mask=mask)

    def encode_batch(self, texts: list[str]) -> list[Any]:
        self.batch_sizes.append(len(texts))
        return [self._one(t) for t in texts]

    def encode(self, text: str) -> Any:
        return self._one(text)


def _session(tokenizer: _FakeTokenizer | None = None, needs_type_ids: bool = False) -> _OnnxEncoderSession:
    enc = object.__new__(_OnnxEncoderSession)
    enc._tokenizer = tokenizer or _FakeTokenizer()
    enc._needs_token_type_ids = needs_type_ids
    return enc


def _flat_texts(buckets: list[list[str]]) -> list[str]:
    return [t for b in buckets for t in b]
