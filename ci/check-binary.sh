#!/usr/bin/env bash
# Linkage checks plus a local scan/export smoke test (Linux: busybox, no network; macOS: env -i).
# Every probe captures its output before matching it, so pipefail plus an early-exiting grep can
# never turn a failure into a pass.
set -euo pipefail
static_only=false
if [ "${1:-}" = --static-only ]; then static_only=true; shift; fi
bin=${1:?usage: check-binary.sh [--static-only] BIN}
bin=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")
cd "$(dirname "$0")/.."

case "$(uname -s)" in
Linux)
    phdr=$(readelf -lW "$bin")
    dyn=$(readelf -dW "$bin")
    if grep -q 'program interpreter' <<<"$phdr"; then echo "error: $bin has a dynamic loader" >&2; exit 1; fi
    if grep -q '(NEEDED)' <<<"$dyn"; then printf '%s\n' "$dyn" >&2; echo "error: $bin needs shared libraries" >&2; exit 1; fi
    ;;
Darwin)
    libs=$(otool -L "$bin")
    bad=$(tail -n +2 <<<"$libs" | awk '{print $1}' | grep -v -E '^(/usr/lib/|/System/Library/)' || true)
    if [ -n "$bad" ]; then echo "error: non-system dylibs: $bad" >&2; exit 1; fi
    lc=$(otool -l "$bin")
    minos=$(awk '/LC_BUILD_VERSION/ { f = 1 } f && $1 == "minos" { print $2; exit }' <<<"$lc")
    if [ "$minos" != 11.0 ]; then echo "error: minos is $minos, want 11.0" >&2; exit 1; fi
    if [ "$(uname -m)" = arm64 ]; then codesign --verify --strict "$bin"; fi
    ;;
*) echo "error: unsupported OS $(uname -s)" >&2; exit 1 ;;
esac
if $static_only; then exit 0; fi

: "${VERSION:?}" "${NIFFLER_GIT_SHA:?}"
mkdir -p target
work=$(mktemp -d "$PWD/target/smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/root/app"
ssh-keygen -q -t ed25519 -N '' -C smoke -f "$work/root/app/id_ed25519"
printf 'DB_PASSWORD=Sup3rS3cretPassw0rd!\n' > "$work/root/app/.env"
case "$(uname -s)" in
Darwin)
    env -i HOME="$work" PATH=/usr/bin:/bin VERSION="$VERSION" NIFFLER_GIT_SHA="$NIFFLER_GIT_SHA" \
        NIFFLER="$bin" WORK="$work" sh ci/smoke.sh
    ;;
Linux)
    docker build -q -t niffler-smoke -f ci/smoke.Dockerfile ci >/dev/null
    docker run --rm --network none --user "$(id -u):$(id -g)" \
        -e VERSION -e NIFFLER_GIT_SHA -e NIFFLER=/niffler -e WORK=/work \
        -v "$bin:/niffler:ro" -v "$work:/work" -v "$PWD/ci/smoke.sh:/smoke.sh:ro" \
        niffler-smoke sh /smoke.sh
    ;;
esac
