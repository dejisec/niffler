#!/usr/bin/env bash
# Release metadata for .github/workflows/release.yml. A tag push publishes only when the tag, the
# Cargo.toml and Cargo.lock versions and a dated CHANGELOG section agree and the tag is on main.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${GITHUB_OUTPUT:-/dev/stdout}

version=$(awk -F'"' '/^\[/ { s = $0 } s == "[package]" && /^version[[:space:]]*=/ { print $2; exit }' Cargo.toml)
[ -n "$version" ] || { echo "::error::no [package] version in Cargo.toml"; exit 1; }
lock=$(awk -F'"' '$0 == "name = \"niffler\"" { getline; print $2; exit }' Cargo.lock)
[ "$lock" = "$version" ] || { echo "::error::Cargo.lock has niffler $lock, Cargo.toml has $version"; exit 1; }

case "$version" in *-dev*) notes_key=Unreleased ;; *) notes_key=$version ;; esac
case "$version" in *-*) prerelease=true ;; *) prerelease=false ;; esac

publish=false
if [ "${EVENT:-}" = push ] && [ "${REF_TYPE:-}" = tag ]; then
    [ "${REF_NAME:-}" = "v$version" ] || { echo "::error::tag ${REF_NAME:-} does not match Cargo.toml version $version"; exit 1; }
    [ "$notes_key" != Unreleased ] || { echo "::error::refusing to publish a -dev version"; exit 1; }
    heading="^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}\$"
    grep -Eq "$heading" CHANGELOG.md || { echo "::error::CHANGELOG.md has no '## [$version] - YYYY-MM-DD' section"; exit 1; }
    git merge-base --is-ancestor HEAD origin/main || { echo "::error::$REF_NAME is not on main"; exit 1; }
    publish=true
fi
git_sha=$(git rev-parse HEAD | cut -c1-12)
printf 'version=%s\nprerelease=%s\npublish=%s\nnotes_key=%s\ngit_sha=%s\n' \
    "$version" "$prerelease" "$publish" "$notes_key" "$git_sha" >> "$out"
