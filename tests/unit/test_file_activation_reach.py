"""Each file record carries when its agent loads it (`activation`) and which project files and
folders its text points at (`reach`); the wire carries both as codes and paths, never text."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.mapper.inspect import _detect_file_activation, load_registry
from reporails_cli.core.mapper.reach import record_reach
from reporails_cli.core.platform.adapters.payload import project_payload
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord, RulesetMap, RulesetSummary


def _activation(root: Path, rel: str, frontmatter: str = "", registry=None) -> str:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"---\n{frontmatter}---\n\nBody.\n" if frontmatter else "Body.\n", encoding="utf-8")
    return _detect_file_activation(path, root, registry or load_registry(RunContext()), RunContext())[5]


def _map(root: Path, files: dict[str, str], tokens: dict[str, list[str]] | None = None) -> RulesetMap:
    records, atoms = [], []
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        records.append(FileRecord(path=p.as_posix(), content_hash="sha256:x"))
        if tokens and rel in tokens:
            atoms.append(
                Atom(
                    line=1,
                    text="t",
                    kind="instruction",
                    charge="NEUTRAL",
                    charge_value=0,
                    modality="none",
                    specificity="named",
                    named_tokens=tokens[rel],
                    file_path=p.as_posix(),
                )
            )
    return RulesetMap(
        schema_version="1",
        embedding_model="m",
        generated_at="t",
        files=tuple(records),
        atoms=tuple(atoms),
        summary=RulesetSummary(n_atoms=len(atoms), n_charged=0, n_neutral=len(atoms)),
    )


def _reach(root: Path, files: dict[str, str], tokens=None) -> dict[str, tuple[str, ...]]:
    m = _map(root, files, tokens)
    record_reach(m, root, RunContext().expand_user)
    return {
        Path(f.path).relative_to(root).as_posix(): tuple(Path(r).relative_to(root).as_posix() for r in f.reach)
        for f in m.files
    }


@pytest.mark.unit
@pytest.mark.subsys_map
def test_wire_carries_act_and_reach_but_no_text(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    m = _map(tmp_path, {"CLAUDE.md": "Secret prose `src`.\n"}, {"CLAUDE.md": ["src"]})
    m.files[0].activation = "always"
    record_reach(m, tmp_path, RunContext().expand_user)
    files = project_payload(m, RunContext().home().anchors(tmp_path))["files"]
    assert files[0]["act"] == "always"
    assert files[0]["reach"] == ["src"]
    assert "Secret prose" not in repr(files)
    bare = _map(tmp_path, {"b/CLAUDE.md": "x\n"})
    bare.files[0].activation = ""
    out = project_payload(bare, RunContext().home().anchors(tmp_path))["files"][0]
    assert "act" not in out and "reach" not in out
