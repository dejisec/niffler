#!/bin/sh
# Per-commit gate. Stops at the first failing stage and prints that stage's log.
set -eu
cd "$(dirname "$0")/.."

usage() {
    cat <<'EOF'
usage: ci/gate.sh [--full] [--lab] [--server auto|kernel|ganesha]

  --full         also check the build without nfs4, the MSRV, the docs, cargo deny and
                 the release scripts
  --lab          also run lab/run.sh
  --server KIND  lab server for --lab (default ganesha)
EOF
}

full=0
lab=0
server=
while [ $# -gt 0 ]; do
    case $1 in
        --full) full=1 ;;
        --lab) lab=1 ;;
        --server)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            server=$2
            shift
            ;;
        --server=*) server=${1#--server=} ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
case $server in
    '') server=ganesha ;;
    auto | kernel | ganesha) [ "$lab" = 1 ] || { usage >&2; exit 2; } ;;
    *) usage >&2; exit 2 ;;
esac

logdir=target/gate
mkdir -p "$logdir"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/niffler-gate.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
passed=0

stage() {
    name=$1
    shift
    log=$logdir/$name.log
    start=$(date +%s)
    if "$@" >"$log" 2>&1; then
        passed=$((passed + 1))
        printf 'PASS %-18s %5ss\n' "$name" "$(($(date +%s) - start))"
    else
        cat "$log" >&2
        printf 'FAIL %-18s %5ss  (log: %s)\n' "$name" "$(($(date +%s) - start))" "$log"
        printf 'gate: FAIL after %d passed stage(s)\n' "$passed"
        exit 1
    fi
}

tree() { git status --porcelain --untracked-files=all; git diff HEAD | git hash-object --stdin; }

# Runs cargo test with an empty TMPDIR; a leftover file or a changed git tree is a failure.
clean_test() {
    before=$(tree)
    TMPDIR=$tmp cargo test --locked "$@" || return 1
    left=$(find "$tmp" -mindepth 1)
    [ -z "$left" ] || { printf 'tests left files behind:\n%s\n' "$left"; return 1; }
    [ "$before" = "$(tree)" ] || { echo 'tests changed the git tree:'; git status --short; return 1; }
}

test_stage() {
    name=$1
    stage "$@"
    secs=$(sed -n 's/^test result: .* finished in \([0-9.]*\)s$/\1/p' "$logdir/$name.log" |
        awk '{ s += $1 } END { printf "%.1f", s }')
    printf '     tests ran for %ss\n' "$secs"
    if awk "BEGIN { exit !($secs > 10) }"; then
        printf 'WARN tests took longer than 10 s (busy machine, or a slow test?)\n'
    fi
}

have() { command -v "$1" >/dev/null 2>&1 || { printf 'SKIP %-18s (not installed)\n' "$1"; return 1; }; }

stage fmt cargo fmt --all --check
stage hygiene ci/hygiene.sh
if have shellcheck; then
    stage shellcheck shellcheck ci/*.sh lab/*.sh lab/*/*.sh lab/server/v4only/*.sh lab/server/lab-ready
fi
if have actionlint; then stage actionlint actionlint; fi
stage clippy cargo clippy --locked --all-targets --all-features -- -D warnings
if [ -z "${NIFFLER_WIKI+set}" ] && [ ! -e ../niffler.wiki ]; then
    printf 'SKIP %-18s (no checkout at ../niffler.wiki or in NIFFLER_WIKI)\n' wiki-checks
fi
test_stage test clean_test --all-features

if [ "$full" = 1 ]; then
    stage clippy-no-nfs4 cargo clippy --locked --all-targets --no-default-features -- -D warnings
    test_stage test-no-nfs4 clean_test --no-default-features --features test-support
    stage no-pkg-config env PKG_CONFIG_LIBDIR=/nonexistent cargo check --locked --no-default-features
    stage msrv cargo +1.95 check --locked --all-targets --all-features
    stage docs env RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps --all-features
    stage deny cargo deny --all-features check
    stage release-selftest ci/release-selftest.sh
fi

if [ "$lab" = 1 ]; then
    stage "lab-$server" lab/run.sh --server "$server"
fi

rm -rf "$logdir"
printf 'gate: PASS (%d stages)\n' "$passed"
