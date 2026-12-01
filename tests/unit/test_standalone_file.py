"""A named markdown file no agent loads is typed `standalone`, and its file record carries the `standalone` loading."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from reporails_cli.core.classify import classify_files
from reporails_cli.core.classify.generic_type import classify_named_unlisted
from reporails_cli.core.discovery.exclusions import no_exclusions, with_named
from reporails_cli.core.heal.apply import heal_remap
from reporails_cli.core.platform.config.run_context import RunContext
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models

_PROMPT = "# review prompt\n\nYou should probably try to check the code carefully.\nSee [notes](missing.md).\n"


def _project(tmp_path: Path) -> tuple[Path, dict[str, Path]]:
    """CLAUDE.md, a link to docs/main.md that imports `docs/extra.md` and links `prompts/linked.md`; a lone prompt."""
    (tmp_path / "docs").mkdir()
    (tmp_path / "prompts").mkdir()
    (tmp_path / "docs" / "main.md").write_text(
        "# Project\n\nRun `uv run pytest` before every commit.\n\n@extra.md\n\nSee [p](../prompts/linked.md).\n",
        encoding="utf-8",
    )
    (tmp_path / "CLAUDE.md").symlink_to(Path("docs") / "main.md")  # a `/` in a link target breaks it on Windows
    files = {name: tmp_path / name for name in ("docs/extra.md", "prompts/linked.md", "prompts/review.md")}
    for path in files.values():
        path.write_text(_PROMPT, encoding="utf-8")
    files["CLAUDE.md"] = tmp_path / "CLAUDE.md"
    return tmp_path, files


def _decide(root: Path, named: list[Path], listing: frozenset[Path] = frozenset()):
    return classify_named_unlisted(
        named,
        lambda: {root / "CLAUDE.md": "main"},
        root,
        listed=lambda path: path.name == "CLAUDE.md",
        listing=listing,
        exclusions=with_named(no_exclusions(root), named),
    )


def _classes(root: Path, named: list[Path], listing: frozenset[Path] = frozenset()) -> dict[str, str]:
    return {cf.path.relative_to(root.resolve()).as_posix(): cf.file_type for cf in _decide(root, named, listing)}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_a_named_file_is_generic_when_imported_and_standalone_when_only_linked(tmp_path: Path) -> None:
    root, files = _project(tmp_path)

    # The `CLAUDE.md` link is listed under the name it is given, so the file it links to is not unlisted.
    assert _classes(root, list(files.values())) == {
        "docs/extra.md": "generic",
        "prompts/linked.md": "standalone",
        "prompts/review.md": "standalone",
    }


def _guide_project(tmp_path: Path, claude_md: str) -> Path:
    """`CLAUDE.md` holding `claude_md`; `docs/guide.md` importing `prompts/x.md`; and the prompt."""
    (tmp_path / "docs").mkdir()
    (tmp_path / "prompts").mkdir()
    (tmp_path / "CLAUDE.md").write_text(
        f"# Project\n\nUse `uv run pytest` for every test run.\n\n{claude_md}\n", encoding="utf-8"
    )
    (tmp_path / "docs" / "guide.md").write_text("# Guide\n\nFollow the steps.\n\n@../prompts/x.md\n", encoding="utf-8")
    (tmp_path / "prompts" / "x.md").write_text(_PROMPT, encoding="utf-8")
    return tmp_path


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize(
    ("claude_md", "listed", "expected"),
    [
        # A markdown link does not load `docs/guide.md`, so its `@` import loads nothing.
        ("Read [the guide](docs/guide.md) before each change.", False, ("standalone", None, None)),
        # `CLAUDE.md` imports `docs/guide.md`, which imports the prompt: a chain of imports loads it.
        ("@docs/guide.md", False, ("generic", ["imported"], ["docs/guide.md"])),
        ("@prompts/x.md", False, ("generic", ["imported"], ["CLAUDE.md"])),
        # A file a capability target lists, reached only by a link, keeps that link as its rules see it.
        ("Read [the prompt](prompts/x.md) before each change.", True, ("referenced", ["read"], ["CLAUDE.md"])),
    ],
)
def test_only_an_import_from_a_loaded_file_loads_a_named_file(
    tmp_path: Path, claude_md: str, listed: bool, expected: tuple[str, list[str] | None, list[str] | None]
) -> None:
    root = _guide_project(tmp_path, claude_md)
    prompt = root / "prompts" / "x.md"

    [record] = _decide(root, [prompt], frozenset({prompt.resolve()}) if listed else frozenset())

    props = record.properties
    assert (record.file_type, props.get("loading_verb"), props.get("link_source_path")) == expected


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_a_file_a_capability_target_lists_is_referenced_not_standalone(tmp_path: Path) -> None:
    root, files = _project(tmp_path)
    linked = files["prompts/linked.md"]

    assert _classes(root, [linked], frozenset({linked.resolve()})) == {"prompts/linked.md": "referenced"}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_the_classifier_takes_the_decided_class_over_the_link_walk(tmp_path: Path) -> None:
    root, files = _project(tmp_path)
    linked = files["prompts/linked.md"]
    exclusions = dataclasses.replace(with_named(no_exclusions(root), [linked]), unlisted=_decide(root, [linked]))

    records = classify_files(
        root, [files["CLAUDE.md"], linked], [], RunContext(), generic_scanning=True, exclusions=exclusions
    )

    [record] = [r for r in records if r.path == linked]
    assert record.file_type == "standalone"
    assert record.properties["loading"] == "standalone"
    assert "format" not in record.properties


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_heal
def test_heal_remap_keeps_the_standalone_loading_of_a_named_file(tmp_path: Path) -> None:
    prompt = tmp_path / "prompts" / "review.md"
    prompt.parent.mkdir()
    prompt.write_text(_PROMPT, encoding="utf-8")
    root = RunContext().configured_root(tmp_path)

    remapped = heal_remap(RunContext(), root.root, FakeDaemonTransport(), no_models(), frozenset({prompt.resolve()}))(
        [prompt]
    )

    assert remapped is not None
    assert [r.loading for r in remapped.files] == ["standalone"]


def _discover(root: Path, named: Path, agent: str):
    """The scope of a run naming `named` under `agent` ("" auto-detects), and the class it gives that file."""
    from reporails_cli.core.pipeline.mapping import discover_scope
    from reporails_cli.core.platform.dto.pipeline import NamedPaths

    scope = discover_scope(
        RunContext(), root, agent, None, None, named=NamedPaths(frozenset({named.resolve()})), narrowed=True
    )
    classes = {cf.path: cf.file_type for cf in scope.exclusions.unlisted}
    placed = {f.resolve() for d in scope.filtered for f in (*d.instruction_files, *d.rule_files, *d.config_files)}
    return classes.get(named.resolve()), named.resolve() in placed


def _two_agent_project(tmp_path: Path) -> Path:
    (tmp_path / ".github").mkdir()
    (tmp_path / "CLAUDE.md").write_text("# Project\n\nRun `uv run pytest` before every commit.\n", encoding="utf-8")
    copilot = tmp_path / ".github" / "copilot-instructions.md"
    copilot.write_text("# Copilot\n\nRun `npm test` before each commit.\n", encoding="utf-8")
    return copilot


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_another_agents_file_under_an_explicit_agent_is_neither_standalone_nor_in_the_run(tmp_path: Path) -> None:
    """Copilot's file is loaded by an agent, so it is not `standalone`; `--agent claude` does not carry it."""
    copilot = _two_agent_project(tmp_path)

    assert _discover(tmp_path, copilot, "claude") == (None, False)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_the_file_is_a_copilot_file_under_an_explicit_copilot_agent(tmp_path: Path) -> None:
    copilot = _two_agent_project(tmp_path)

    assert _discover(tmp_path, copilot, "copilot") == (None, True)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_an_import_loads_a_named_file_only_for_an_agent_that_honours_at_path_imports(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text(
        "# Agents\n\nRun `uv run pytest` before every commit.\n\n@x.md\n", encoding="utf-8"
    )
    (tmp_path / "CLAUDE.md").write_text(
        "# Project\n\nRun `uv run pytest` before every commit.\n\n@x.md\n", encoding="utf-8"
    )
    named = tmp_path / "x.md"
    named.write_text(_PROMPT, encoding="utf-8")

    assert _discover(tmp_path, named, "codex")[0] == "standalone"
    assert _discover(tmp_path, named, "claude")[0] == "generic"


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize(
    ("agent", "value"),
    [("claude", "yes"), ("cursor", "no"), ("antigravity", "no"), ("codex", "no"), ("copilot", "no"), ("core", "no")],
)
def test_each_agent_config_states_whether_it_honours_at_path_imports(agent: str, value: str) -> None:
    assert RunContext().rules().config(agent).at_path_imports.value == value


_STYLE = "# Style\n\nUse ruff format on every changed Python file before committing.\n\nNEVER push directly to main.\n"


def _home_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, link: bool) -> tuple[Path, Path]:
    """`(home agent folder, its rules/style.md)`, the file a plain file or a link to one in a dotfiles folder."""
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    rules = home / ".claude" / "rules"
    rules.mkdir(parents=True)
    style = rules / "style.md"
    if link:
        (tmp_path / "dotfiles").mkdir()
        (tmp_path / "dotfiles" / "style.md").write_text(_STYLE, encoding="utf-8")
        style.symlink_to(tmp_path / "dotfiles" / "style.md")
    else:
        style.write_text(_STYLE, encoding="utf-8")
    return home / ".claude", style


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize("link", [False, True], ids=["plain", "link"])
def test_a_user_level_rule_file_is_placed_with_the_agent_whose_folder_holds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link: bool
) -> None:
    """Nothing is detected in `~/.claude` and no agent is pinned; claude and copilot both list the file."""
    from reporails_cli.core.pipeline.mapping import discover_scope
    from reporails_cli.core.platform.dto.pipeline import NamedPaths

    root, style = _home_rules(tmp_path, monkeypatch, link=link)

    scope = discover_scope(RunContext(), root, "", None, None, named=NamedPaths(frozenset({style})), narrowed=True)

    held = {d.agent_type.id for d in scope.filtered if style.resolve() in [f.resolve() for f in d.rule_files]}
    assert held == {"claude"}
