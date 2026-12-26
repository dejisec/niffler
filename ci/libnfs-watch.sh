#!/usr/bin/env bash
# Compares upstream libnfs (newest release tag, master) with the pin; prints a Markdown report and
# sets `changed`/`head` outputs. libnfs is invisible to Dependabot.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. ci/libnfs.env
repo=https://github.com/sahlberg/libnfs
tags=$(git ls-remote --tags --refs "$repo" 'refs/tags/libnfs-*')
latest=$(sed -n 's#.*refs/tags/libnfs-##p' <<<"$tags" | sort -V | tail -n 1)
# The pattern also matches refs ending in /HEAD (upstream has a stray refs/remotes/origin/HEAD).
head=$(git ls-remote "$repo" HEAD | awk '$2 == "HEAD" { print $1 }')
[ -n "$latest" ] && [ -n "$head" ] || { echo "libnfs-watch: no tags or HEAD from $repo" >&2; exit 1; }
set -- ci/patches/libnfs/*.patch
changed=false
echo "Pinned: libnfs $LIBNFS_VERSION with $# backported patches (niffler.$LIBNFS_PATCHLEVEL); upstream reviewed up to $LIBNFS_REVIEWED_HEAD."
echo
if [ "$latest" != "$LIBNFS_VERSION" ]; then changed=true; echo "- New release: libnfs $latest"; fi
if [ "$head" != "$LIBNFS_REVIEWED_HEAD" ]; then
    changed=true
    echo "- master moved to $head: $repo/compare/$LIBNFS_REVIEWED_HEAD...$head"
fi
if ! $changed; then echo "- No change upstream."; fi
echo
echo "Follow the libnfs update policy in CONTRIBUTING.md."
printf 'changed=%s\nhead=%s\n' "$changed" "$head" >> "${GITHUB_OUTPUT:-/dev/null}"
