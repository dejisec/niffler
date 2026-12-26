#!/usr/bin/env bash
set -euo pipefail
: "${NFS_TEST_HOST:?run via lab/run.sh}"
# The release's libnfs: pinned, patched, static (ci/libnfs.sh caches it by a stamp).
sh /src/ci/libnfs.sh build /target/libnfs
# shellcheck source=/dev/null
. /src/ci/static-env.sh
use_static_libnfs /target/libnfs
echo "lab: server=$NFS_LAB_SERVER libnfs=$(pkg-config --modversion libnfs) $(rustc --version)"
rpcinfo -T tcp "$NFS_TEST_HOST" nfs 3 >/dev/null || { echo "lab: $NFS_TEST_HOST does not answer NFSv3 portmap queries" >&2; exit 1; }
cd /src
if [[ ${LAB_VALGRIND:-0} != 1 ]]; then
    # The server images have no toolchain, so the runner writes the detection corpus through the
    # shared srv volume, once per lab run (the server wipes /srv at start).
    export NFS_LAB_CORPUS=/srv/nfs/rootsquash/corpus NFS_LAB_CORPUS_EXPECT=$CARGO_TARGET_DIR/corpus-expect.jsonl
    cargo run --locked --all-features --example write_detection_corpus -- \
        "$NFS_LAB_CORPUS" --chown --expect-json "$NFS_LAB_CORPUS_EXPECT"
    exec cargo test --locked --all-features --no-fail-fast -- --ignored --test-threads=1 "$@"
fi

# Memcheck over the v4 shim: its unit tests and every v4 lab test, in-crate and live.
json=$(cargo test --locked --all-features --no-run --message-format=json)
test_bin() {
    jq -r --arg kind "$1" --arg name "$2" 'select(.reason == "compiler-artifact" and .profile.test
        and .target.kind == [$kind] and .target.name == $name) | .executable' <<<"$json"
}
lib=$(test_bin lib niffler)
live=$(test_bin test live)
CARGO_BIN_EXE_niffler=$(jq -r 'select(.reason == "compiler-artifact" and (.profile.test | not)
    and .target.kind == ["bin"] and .target.name == "niffler") | .executable' <<<"$json")
export CARGO_BIN_EXE_niffler
[[ -x $lib && -x $live && -x $CARGO_BIN_EXE_niffler ]] || {
    echo "lab: test executables not found" >&2
    exit 1
}
vg=(valgrind --error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite)
echo "lab: valgrind $(valgrind --version)"
# The panic test would symbolize a backtrace, whose gimli reads trip memcheck.
export RUST_BACKTRACE=0
# memcheck BIN FILTER...: a filter that matches nothing (renamed tests) would pass silently.
memcheck() {
    local bin=$1 filter
    shift
    for filter in "$@"; do
        [[ $("$bin" --list --include-ignored "$filter") == *': test'* ]] || {
            echo "lab: valgrind filter $filter matches no test" >&2
            exit 1
        }
    done
    "${vg[@]}" "$bin" --include-ignored --test-threads=1 "$@"
}
memcheck "$lib" nfs::v4:: nfs::lab::v4::
memcheck "$live" nfs_v4::
