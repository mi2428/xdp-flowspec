#!/usr/bin/env bash
# scripts/changelog-section.sh -- print one release's CHANGELOG section.
#
#   scripts/changelog-section.sh 0.9.2
#
# The release workflow feeds the output to `gh release create --notes-file`, so
# a version without a section fails the release instead of publishing empty
# notes.
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <version>" >&2
    exit 2
fi

version=$1
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(awk -v version="$version" '
    index($0, "## [" version "]") == 1 { found = 1; print; next }
    found && index($0, "## [") == 1 { exit }
    found { print }
' "$root/CHANGELOG.md")

if [ -z "$out" ]; then
    echo "changelog-section.sh: no section for $version in CHANGELOG.md" >&2
    exit 1
fi
printf '%s\n' "$out"
