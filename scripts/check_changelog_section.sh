#!/usr/bin/env bash
# Refuse a release version that has no CHANGELOG.md section.
#
# Usage: scripts/check_changelog_section.sh VERSION
#
# A version whose tag already exists is not a new release and passes. Otherwise
# CHANGELOG.md must hold a line exactly `## VERSION`. Run from the repository
# root (pre-release-check.sh and the release workflow both do).

set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: check_changelog_section.sh VERSION" >&2
  exit 2
fi

version="$1"

if git rev-parse -q --verify "refs/tags/$version" >/dev/null; then
  echo "Tag $version already exists; no new CHANGELOG.md section required."
  exit 0
fi

if grep -qxF "## $version" CHANGELOG.md 2>/dev/null; then
  echo "CHANGELOG.md has a section for $version."
  exit 0
fi

echo "CHANGELOG.md has no '## $version' section, and tag $version does not exist: add the section before releasing $version." >&2
exit 1
