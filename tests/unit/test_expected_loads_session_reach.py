"""`expected_loads` lists what a session in a folder can invoke from every scope, installed plugins included,
and labels each file and says whether the memory index links each topic file."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.discovery.agent_discovery import claude_project_dir
from reporails_cli.core.discovery.plugin_roots import installed_plugin_roots
from reporails_cli.core.mapper.labels import file_label
from reporails_cli.core.pipeline.expected_loads import expected_loads
from reporails_cli.core.platform.config import claude_settings
from reporails_cli.core.platform.config.bootstrap import claude_plugins_dir
from reporails_cli.core.platform.config.claude_settings import enabled_plugins
from reporails_cli.core.platform.config.config import get_rules_path
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import as_list, as_object, as_str

pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify, pytest.mark.subsys_xray]

SKILL = "---\nname: {name}\ndescription: Does {name}.\n---\n\n# {name}\n\nRun the checks.\n"


@pytest.fixture(autouse=True)
def _no_managed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real = claude_settings._settings_patterns

    def patterns(rules_root: Path) -> dict[str, list[str]]:
        scopes = real(rules_root)
        scopes["managed"] = [str(tmp_path / "managed" / "managed-settings.json")]
        scopes["managed_dropin"] = [str(tmp_path / "managed" / "d" / "*.json")]
        return scopes

    monkeypatch.setattr(claude_settings, "_settings_patterns", patterns)


@pytest.fixture(autouse=True)
def _plugins_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CLAUDE_CODE_PLUGIN_CACHE_DIR", str(tmp_path / "plugins"))


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    _write(root / "CLAUDE.md", "# Rules\n\nRun the tests.\n")
    return root


def _plugin(tmp_path: Path, plugin_id: str, name: str, *, scope: str = "user", project: Path | None = None) -> Path:
    base = tmp_path / "plugins" / "cache" / name
    _write(base / "skills" / "y" / "SKILL.md", SKILL.format(name="y"))
    _write(base / "skills" / "y" / "ref.md", "# ref\n")
    _write(base / "agents" / "sub" / "helper.md", "---\nname: helper\ndescription: Helps.\n---\n\n# Helper\n")
    _write(base / "commands" / "go.md", "---\ndescription: Go.\n---\n\n# Go\n")
    install: dict[str, str] = {"scope": scope, "installPath": str(base), "version": "1.0.0"}
    if project is not None:
        install["projectPath"] = str(project)
    registry = tmp_path / "plugins" / "installed_plugins.json"
    known = json.loads(registry.read_text()) if registry.is_file() else {"version": 2, "plugins": {}}
    known["plugins"][plugin_id] = [install]
    _write(registry, json.dumps(known))
    return base


def _invocable(root: Path) -> dict[tuple[str, str], dict[str, object]]:
    items = [as_object(i) for i in as_list(expected_loads(RunContext(), root)["invocable"])]
    return {(as_str(i["file_type"]), as_str(i["label"])): dict(i) for i in items}


def _files(root: Path) -> dict[str, dict[str, object]]:
    return {
        Path(as_str(as_object(f)["path"])).name: dict(as_object(f))
        for f in as_list(expected_loads(RunContext(), root)["files"])
    }


def _memory(root: Path) -> Path:
    return claude_project_dir(RunContext().home().user_home, root) / "memory"


def test_the_plugins_root_follows_the_environment(tmp_path: Path) -> None:
    assert claude_plugins_dir() == tmp_path / "plugins"


def test_enabled_plugins_merge_key_by_key_with_the_highest_source_winning(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(Path.home() / ".claude" / "settings.json", json.dumps({"enabledPlugins": {"a@m": True, "b@m": True}}))
    _write(root / ".claude" / "settings.json", json.dumps({"enabledPlugins": {"b@m": False, "c@m": True}}))
    _write(root / ".claude" / "settings.local.json", json.dumps({"enabledPlugins": {"c@m": False}}))
    assert enabled_plugins(root, get_rules_path()) == {"a@m": True, "b@m": False, "c@m": False}


def test_a_plugin_installed_for_another_project_does_not_apply(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _plugin(tmp_path, "mine@m", "mine", scope="project", project=root)
    _plugin(tmp_path, "theirs@m", "theirs", scope="project", project=tmp_path / "elsewhere")
    assert [plugin_id for plugin_id, _ in installed_plugin_roots(RunContext(), root)] == ["mine@m"]


def test_a_memory_topic_label_drops_its_type_prefix(tmp_path: Path) -> None:
    path = tmp_path / "feedback_energy_misleading.md"
    assert file_label("memory", path, "w", memory_type="feedback") == "energy_misleading"
    assert file_label("memory", path, "w", memory_type=None) == "feedback_energy_misleading"
    assert file_label("memory", tmp_path / "MEMORY.md", "w", memory_type=None) == "MEMORY.md"


def test_labels_follow_the_kind_of_file(tmp_path: Path) -> None:
    assert file_label("skills", tmp_path / "skills" / "demo" / "SKILL.md", "w") == "demo"
    assert file_label("agents", tmp_path / "helper.md", "w") == "helper"
    assert file_label("skills", tmp_path / "skills" / "demo" / "SKILL.md", "w", plugin="p@m") == "p:demo"
    assert file_label("agents", tmp_path / "helper.md", "w", plugin="p@m") == "p:helper"
    assert file_label("main", tmp_path / "CLAUDE.md", "CLAUDE.md") == "CLAUDE.md"
