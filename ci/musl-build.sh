#!/bin/sh
# Runs inside ci/musl.Dockerfile (see ci/build-linux-musl.sh).
set -eu
# shellcheck source=/dev/null
. ci/static-env.sh
prefix="/src/target/libnfs-$TARGET"
sh ci/libnfs.sh build "$prefix"
rustup toolchain install --profile minimal --no-self-update
rustup target add "$TARGET"
use_static_libnfs "$prefix"
export CFLAGS="$HARDEN_CFLAGS"
case "$1" in
    build) cargo build --release --locked --target "$TARGET" ;;
    # Without LTO, in its own directory so the binary to ship is not replaced. musl's allocator is so
    # slow with many threads that the paused-clock tests outlive their 120 s guard.
    test)
        RUST_TEST_THREADS=4 CARGO_PROFILE_RELEASE_LTO=off CARGO_TARGET_DIR=target/release-tests \
            cargo test --release --locked --target "$TARGET" --all-features
        ;;
    *) echo "usage: musl-build.sh build|test" >&2; exit 2 ;;
esac
