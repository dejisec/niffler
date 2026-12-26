#!/usr/bin/env bash
# Prints the CHANGELOG.md section for a version (or Unreleased), without its heading and link refs.
set -euo pipefail
key=${1:?usage: release-notes.sh VERSION|Unreleased}
cd "$(dirname "$0")/.."
notes=$(awk -v h="## [$key]" 'index($0, h) == 1 { on = 1; next }
    on && /^## \[/ { exit } on && /^\[[^]]+\]: / { next } on { print }' CHANGELOG.md)
[ -n "${notes//[[:space:]]/}" ] || { echo "CHANGELOG.md has no notes for $key" >&2; exit 1; }
printf '%s\n' "$notes"
