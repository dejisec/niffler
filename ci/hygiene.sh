#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
status=0
fail() { printf 'hygiene: %s\n' "$1" >&2; [ -z "${2:-}" ] || printf '%s\n' "$2" >&2; status=1; }

hidden=$(git status --porcelain --ignored --untracked-files=all -- \
        build.rs Cargo.toml src tests examples lab ci static templates rules .github |
    sed -n 's/^!! //p' | grep -Ev '(^|/)(\.DS_Store|\._[^/]*)$|^lab/\.state/' || true)
[ -z "$hidden" ] || fail "ignored files under source directories (fix .gitignore or delete them):" "$hidden"

dev_deps=$(awk '/^\[/ { s = ($0 == "[dev-dependencies]") } s && /^[A-Za-z0-9_-]+[ \t]*=/ { print $1 }' Cargo.toml)
for dep in $dev_deps; do
    id=$(printf '%s' "$dep" | tr - _)
    grep -rqw --include='*.rs' "$id" src tests || fail "dev-dependency $dep is not used in src/ or tests/"
done

bad=$(grep -rn --include='*.rs' '#\[ignore' src tests | grep -v '#\[ignore = "lab"\]' || true)
[ -z "$bad" ] || fail 'only #[ignore = "lab"] is allowed:' "$bad"
bad=$(grep -rln --include='*.rs' '#\[ignore' tests | grep -v '^tests/live/' || true)
[ -z "$bad" ] || fail 'integration-level lab tests live in tests/live/:' "$bad"
bad=$(grep -rn --include='*.rs' 'temp_dir()' src tests || true)
[ -z "$bad" ] || fail 'use a per-test tempfile::TempDir:' "$bad"
bad=$(grep -rn --include='*.rs' 'tempdir_in(env!("CARGO_MANIFEST_DIR")' tests || true)
[ -z "$bad" ] || fail 'tests must not write into the source tree:' "$bad"

bad=$(grep -rln --include='*.rs' 'NFS_TEST_\|NFS_LAB_' src tests | grep -v '^src/testkit/lab.rs$' || true)
[ -z "$bad" ] || fail 'lab environment is read only through testkit::lab:' "$bad"

bad=$(grep -nE 'uses: ' .github/workflows/*.yml | grep -vE 'uses: (\./|[^@ ]+@[0-9a-f]{40} # v)' || true)
[ -z "$bad" ] || fail 'pin actions to a commit SHA with the tag in a comment:' "$bad"
bad=$(grep -A3 -n 'uses: actions/checkout@' .github/workflows/*.yml | awk '
    /uses: actions\/checkout@/ { if (at != "" && !ok) print at; at = $0; ok = 0 }
    /persist-credentials: false/ { ok = 1 }
    END { if (at != "" && !ok) print at }')
[ -z "$bad" ] || fail 'checkouts need persist-credentials: false:' "$bad"

exit "$status"
