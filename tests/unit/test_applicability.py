"""Applicability unit tests — filesystem feature detection."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext


class TestDetectFeaturesFilesystem:
    """Test detect_features_filesystem with real temp directories."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_directory_no_features(self, tmp_path: Path) -> None:
        """Empty directory should detect no features."""
        from reporails_cli.core.discovery.features import detect_features_filesystem

        features = detect_features_filesystem(RunContext(), tmp_path)

        assert features.has_instruction_file is False
        assert features.has_path_scoped_rules is False
        assert features.discovery.has_multiple_instruction_files is False
