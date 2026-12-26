#!/usr/bin/env bash
# Exercises release-meta.sh, release-notes.sh and release-env-check.sh in a scratch repository with
# a stubbed `gh`; needs git and jq, no network and no token.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target
work=$(mktemp -d "$PWD/target/release-selftest.XXXXXX")
trap 'rm -rf "$work"' EXIT
failures=0
pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1" >&2; failures=$((failures + 1)); }

# expect NAME 0|1 PATTERN CMD...: exit status and a line of the combined output must match.
expect() {
    local name=$1 want=$2 pattern=$3 got=0 output
    shift 3
    output=$("$@" 2>&1) || got=1
    if [ "$got" != "$want" ]; then
        fail "$name: exit status $got, want $want"$'\n'"$output"
    elif ! grep -Eq -- "$pattern" <<<"$output"; then
        fail "$name: output lacks /$pattern/"$'\n'"$output"
    else
        pass "$name"
    fi
}

repo=$work/repo
mkdir -p "$repo/ci" "$work/bin"
cp ci/release-meta.sh ci/release-notes.sh "$repo/ci/"
git_() { git -C "$repo" -c user.name=selftest -c user.email=selftest@example.invalid -c commit.gpgsign=false "$@"; }
git_ init -q
manifest() {
    printf '[package]\nname = "niffler"\nversion = "%s"\n\n[dependencies]\nversion = "9.9.9"\n' "$1" > "$repo/Cargo.toml"
    printf '[[package]]\nname = "aaa"\nversion = "0.1.0"\n\n[[package]]\nname = "niffler"\nversion = "%s"\n' "${2:-$1}" > "$repo/Cargo.lock"
}
changelog() {
    printf '# Changelog\n\n%s\n\n- Something changed.\n\n## [1.2.0] - 2026-06-08\n\n- Older.\n\n[%s]: https://example.invalid/compare\n' "$1" "$2" > "$repo/CHANGELOG.md"
}
commit() { git_ add -A && git_ commit -q -m "$1"; }
meta() { (cd "$repo" && env -u GITHUB_OUTPUT "$@" ci/release-meta.sh); }
tag_push() { meta EVENT=push REF_TYPE=tag REF_NAME="$1"; }

manifest 2.0.0-dev
changelog '## [Unreleased]' Unreleased
commit dev
git_ update-ref refs/remotes/origin/main HEAD
expect "meta: a dry run of a -dev version uses the Unreleased notes" 0 '^notes_key=Unreleased$' meta
expect "meta: a dry run does not publish" 0 '^publish=false$' meta
expect "meta: a -dev version is a prerelease" 0 '^prerelease=true$' meta
expect "meta: git_sha is 12 hex digits" 0 '^git_sha=[0-9a-f]{12}$' meta
expect "meta: a -dev tag is refused" 1 'refusing to publish a -dev version' tag_push v2.0.0-dev
expect "meta: a branch push does not publish" 0 '^publish=false$' meta EVENT=push REF_TYPE=branch REF_NAME=main

manifest 2.0.0 2.0.0-dev
commit lock-behind
expect "meta: Cargo.lock must match Cargo.toml" 1 'Cargo.lock has niffler 2.0.0-dev, Cargo.toml has 2.0.0' meta

manifest 2.0.0
commit release-undated
git_ update-ref refs/remotes/origin/main HEAD
expect "meta: the tag must match the version" 1 'tag v2.0.1 does not match Cargo.toml version 2.0.0' tag_push v2.0.1
expect "meta: an undated CHANGELOG section is refused" 1 "has no '## \[2.0.0\] - YYYY-MM-DD' section" tag_push v2.0.0
changelog '## [2x0x0] - 2027-01-05' 2x0x0
commit dots-are-literal
git_ update-ref refs/remotes/origin/main HEAD
expect "meta: the version's dots match only dots" 1 "has no '## \[2.0.0\] - YYYY-MM-DD' section" tag_push v2.0.0

changelog '## [2.0.0] - 2027-01-05' 2.0.0
commit release
expect "meta: a tag not on main is refused" 1 'v2.0.0 is not on main' tag_push v2.0.0
git_ update-ref refs/remotes/origin/main HEAD
expect "meta: a dated release tag on main publishes" 0 '^publish=true$' tag_push v2.0.0
expect "meta: a release uses its own notes" 0 '^notes_key=2\.0\.0$' tag_push v2.0.0
expect "meta: a release is not a prerelease" 0 '^prerelease=false$' tag_push v2.0.0

manifest 2.1.0-rc.1
changelog '## [2.1.0-rc.1] - 2027-02-01' 2.1.0-rc.1
commit rc
git_ update-ref refs/remotes/origin/main HEAD
expect "meta: an -rc tag publishes as a prerelease" 0 '^prerelease=true$' tag_push v2.1.0-rc.1

notes() { (cd "$repo" && ci/release-notes.sh "$@"); }
changelog '## [Unreleased]' Unreleased
expect "notes: the section body is printed" 0 '^- Something changed\.$' notes Unreleased
# notes_lack NAME KEY PATTERN: the notes for KEY print, and no line of them matches PATTERN.
notes_lack() {
    local out
    if out=$(notes "$2") && ! grep -Eq -- "$3" <<<"$out"; then pass "$1"; else fail "$1"$'\n'"${out:-}"; fi
}
notes_lack "notes: no heading and no next section" Unreleased '^(## |- Older)'
expect "notes: the last section is printed" 0 '^- Older\.$' notes 1.2.0
notes_lack "notes: the last section drops the link refs" 1.2.0 '^\[Unreleased\]: '
expect "notes: a missing section fails" 1 'has no notes for 9\.9\.9' notes 9.9.9
printf '# Changelog\n\n## [Unreleased]\n\n## [1.2.0] - 2026-06-08\n\n- Older.\n' > "$repo/CHANGELOG.md"
expect "notes: an empty section fails" 1 'has no notes for Unreleased' notes Unreleased

cat > "$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# Stub: `gh api repos/<repo>/environments/release --jq FILTER` against $GH_FIXTURE.
[ "$1 $2 $3" = "api repos/$REPO/environments/release --jq" ] || { echo "gh stub: unexpected: $*" >&2; exit 2; }
[ -f "$GH_FIXTURE" ] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
jq -r "$4" "$GH_FIXTURE"
EOF
chmod +x "$work/bin/gh"
fixture() { printf '%s\n' "$2" > "$work/$1.json"; }
fixture reviewer '{"name":"release","protection_rules":[{"id":1,"type":"branch_policy"},{"id":2,"type":"required_reviewers","prevent_self_review":false,"reviewers":[{"type":"User"}]}]}'
fixture branch-only '{"name":"release","protection_rules":[{"id":1,"type":"branch_policy"}]}'
fixture unprotected '{"name":"release","protection_rules":[]}'
fixture no-rules '{"name":"release"}'
envcheck() {
    PATH="$work/bin:$PATH" GH_TOKEN=stub REPO=owner/repo GH_FIXTURE="$work/$1.json" ci/release-env-check.sh
}
expect "env: a required reviewer passes" 0 '^environment release: branch_policy,required_reviewers$' envcheck reviewer
expect "env: a branch policy alone fails" 1 'has no required reviewer \(rules: branch_policy\)' envcheck branch-only
expect "env: an auto-created environment fails" 1 'has no required reviewer \(rules: none\)' envcheck unprotected
expect "env: no protection_rules key fails" 1 'has no required reviewer \(rules: none\)' envcheck no-rules
expect "env: a missing environment fails closed" 1 "cannot read environment 'release'" envcheck missing
expect "env: no token fails" 1 'GH_TOKEN' env -u GH_TOKEN REPO=owner/repo ci/release-env-check.sh

if [ "$failures" -ne 0 ]; then
    echo "release-selftest: $failures failure(s)" >&2
    exit 1
fi
echo "release-selftest: ok"
