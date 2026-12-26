#!/usr/bin/env bash
# Portable macOS release build: static libnfs, deployment target 11.0.
set -euo pipefail
step=${1:?usage: build-macos.sh build|test}
: "${TARGET:?}"
cd "$(dirname "$0")/.."
NIFFLER_GIT_SHA=${NIFFLER_GIT_SHA:-$(git rev-parse HEAD | cut -c1-12)}
export NIFFLER_GIT_SHA
export MACOSX_DEPLOYMENT_TARGET=11.0
# shellcheck source=/dev/null
. ci/static-env.sh
prefix="$PWD/target/libnfs-$TARGET"
command -v cmake >/dev/null || brew install cmake
command -v pkg-config >/dev/null || brew install pkgconf
sh ci/libnfs.sh build "$prefix"
rustup toolchain install --profile minimal --no-self-update
rustup target add "$TARGET"
use_static_libnfs "$prefix"
export CFLAGS="$HARDEN_CFLAGS"
case "$step" in
    build) cargo build --release --locked --target "$TARGET" ;;
    # Without LTO, in its own directory so the binary to ship is not replaced.
    test)
        CARGO_PROFILE_RELEASE_LTO=off CARGO_TARGET_DIR=target/release-tests \
            cargo test --release --locked --target "$TARGET" --all-features
        ;;
    *) echo "usage: build-macos.sh build|test" >&2; exit 2 ;;
esac
