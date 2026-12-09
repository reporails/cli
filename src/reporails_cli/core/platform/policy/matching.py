"""File-property matching predicates.

Pure predicates that filter classified files by a rule's `FileMatch` criteria.
`None` fields on the match are wildcards. Shared by the classifier's
match-resolution and by the lint runners that target rules to files.
"""

from __future__ import annotations

from pathlib import Path

from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.classify import STANDALONE_TYPE_NAME
from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch

# The file type every agent declares for its main instruction file.
MAIN_TYPE_NAME = "main"
# The cardinality a main instruction file has: one per project.
MAIN_CARDINALITY = "singleton"


def prop_matches(match_val: list[str] | str | None, actual: list[str] | str | None) -> bool:
    """Check a property match criterion against an actual property value.

    Both sides can be scalar or list:
    - match=None: wildcard (always matches)
    - match=str vs actual=str: exact equality
    - match=str vs actual=list: match_val in actual (file has the property)
    - match=list vs actual=str: actual in match_val (rule accepts the value)
    - match=list vs actual=list: sets intersect (any overlap)
    """
    if match_val is None:
        return True
    if actual is None:
        return False
    if isinstance(match_val, list) and isinstance(actual, list):
        return bool(set(match_val) & set(actual))
    if isinstance(match_val, list):
        return actual in match_val
    if isinstance(actual, list):
        return match_val in actual
    return actual == match_val


# FileMatch properties compared by file_matches(), single-sourced so the
# serializer (core/lint/rule_pages.serialize_match) cannot drift from
# what matching actually compares. `type` is compared separately, first.
# The eight properties an agent config declares on a file type.
DECLARED_PROPERTIES: tuple[str, ...] = (
    "scope",
    "format",
    "cardinality",
    "lifecycle",
    "maintainer",
    "vcs",
    "loading",
    "precedence",
)


def extract_properties(spec: JsonObject) -> dict[str, str | list[str]]:
    """Extract properties from a file type spec as text, a multi-valued property as a list of text.

    A property set to null is left out.
    """
    result: dict[str, str | list[str]] = {}
    for key, value in spec.items():
        if key not in DECLARED_PROPERTIES or value is None:
            continue
        result[key] = [str(item) for item in value] if isinstance(value, list) else str(value)
    return result


# The properties classification derives from file content and link edges.
DERIVED_PROPERTIES: tuple[str, ...] = ("content_format", "loading_verb", "link_source_type")
# Serialization order: `content_format` follows `format`, the other derived properties come last.
MATCH_PROPERTIES: tuple[str, ...] = (
    *DECLARED_PROPERTIES[:2],
    DERIVED_PROPERTIES[0],
    *DECLARED_PROPERTIES[2:],
    *DERIVED_PROPERTIES[1:],
)


def is_wildcard_match(match: FileMatch) -> bool:
    """True when `match` names no criterion at all (`match: {}` — targets every file).

    A match that names ANY criterion — `{type: config}`, `{format: freeform}`,
    `{cardinality: hierarchical}` — is a targeting statement, so a consumer that
    finds no file satisfying it must run the rule on nothing rather than fall
    back to every file. Only a fully-wildcard match may fall back.
    """
    return match.type is None and all(getattr(match, prop) is None for prop in MATCH_PROPERTIES)


def file_matches(cf: ClassifiedFile, match: FileMatch, *, agnostic: bool = False) -> bool:
    """Check if a classified file matches the given criteria.

    A rule every agent shares (`agnostic`) that names the `main` type also covers a `standalone`
    file: a named file no agent loads is read as a main instruction file, with a main file's
    cardinality. A rule that names a `loading` still skips it: the file is chosen by its type, not by the
    loading its type declares. An agent's own rule keeps matching the real type, so it skips the file.
    """
    if cf.file_type == STANDALONE_TYPE_NAME and match.loading is not None:
        return False
    props = cf.properties
    if not prop_matches(match.type, cf.file_type):
        if not (agnostic and cf.file_type == STANDALONE_TYPE_NAME and prop_matches(match.type, MAIN_TYPE_NAME)):
            return False
        props = {**props, "cardinality": MAIN_CARDINALITY}
    return all(prop_matches(getattr(match, prop), props.get(prop)) for prop in MATCH_PROPERTIES)


def match_files(
    classified: list[ClassifiedFile],
    match: FileMatch,
    *,
    agnostic: bool = False,
) -> list[ClassifiedFile]:
    """Filter classified files by property match. None properties are wildcards.

    Args:
        classified: Previously classified files
        match: Match criteria (None fields match everything)
        agnostic: Whether the matching rule is shared by every agent (see `file_matches`)

    Returns:
        Filtered list of ClassifiedFile
    """
    return [cf for cf in classified if file_matches(cf, match, agnostic=agnostic)]


def deterministic_targets(
    match: FileMatch | None,
    instruction_files: list[Path],
    classified: list[ClassifiedFile],
    *,
    agnostic: bool = False,
) -> list[Path]:
    """The files a deterministic rule runs on: those its `match` criteria select, else every instruction file."""
    if match:
        return [cf.path for cf in match_files(classified, match, agnostic=agnostic)]
    return instruction_files
