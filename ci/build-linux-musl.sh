#!/usr/bin/env bash
# Static musl release build in the pinned Alpine builder, run as the invoking user.
set -euo pipefail
step=${1:?usage: build-linux-musl.sh build|test}
: "${TARGET:?}"
cd "$(dirname "$0")/.."
NIFFLER_GIT_SHA=${NIFFLER_GIT_SHA:-$(git rev-parse HEAD | cut -c1-12)}
export NIFFLER_GIT_SHA
mkdir -p target
docker build --pull -q -t niffler-musl-builder -f ci/musl.Dockerfile ci >/dev/null
docker run --rm --user "$(id -u):$(id -g)" \
    -e TARGET -e NIFFLER_GIT_SHA -e CARGO_TERM_COLOR -e CARGO_INCREMENTAL -e CARGO_BUILD_JOBS \
    -e HOME=/tmp -e RUSTUP_HOME=/src/target/musl-rustup -e CARGO_HOME=/src/target/musl-cargo \
    -v "$PWD:/src" -w /src niffler-musl-builder sh ci/musl-build.sh "$step"
