"""Unit coverage for the encode thread-pool budget."""

from __future__ import annotations


from reporails_cli.core.mapper import encode_pool
from reporails_cli.core.platform.config.run_context import RunContext


def _intra_threads() -> int:
    environment = RunContext().environment()
    return encode_pool.ort_intra_threads(environment.ort_threads, environment.encode_workers)
