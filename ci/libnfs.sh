#!/bin/sh
# Static libnfs from the pinned tarball plus ci/patches/libnfs (see CONTRIBUTING).
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=/dev/null
. "$here/libnfs.env"
# shellcheck source=/dev/null
. "$here/static-env.sh"
tarball="libnfs-$LIBNFS_VERSION.tar.gz"
url="https://github.com/sahlberg/libnfs/archive/refs/tags/libnfs-$LIBNFS_VERSION.tar.gz"

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

jobs() {
    if [ -n "${CARGO_BUILD_JOBS:-}" ]; then
        echo "$CARGO_BUILD_JOBS"
    else
        getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2
    fi
}

fetch() {
    mkdir -p "$1"
    curl -fsSL --retry 3 -o "$1/$tarball" "$url"
    echo "$LIBNFS_SHA256  $1/$tarball" | sha256 -c - >/dev/null
}

unpack() {
    fetch "$1"
    tar -xzf "$1/$tarball" -C "$1"
    set -- "$1"/libnfs-*/
    if [ $# -ne 1 ] || [ ! -f "$1/CMakeLists.txt" ]; then
        echo "libnfs.sh: unexpected tarball layout" >&2
        exit 1
    fi
    for p in "$here"/patches/libnfs/*.patch; do
        patch -p1 -s -N -F0 -d "$1" -i "$p"
    done
    # Apple's patch keeps backups of files it patched at an offset; the tarball has no *.orig.
    find "$1" -name '*.orig' -type f -exec rm -f {} +
    src=${1%/}
}

stamp() {
    { echo "$LIBNFS_VERSION $LIBNFS_SHA256 $LIBNFS_PATCHLEVEL $HARDEN_CFLAGS ${MACOSX_DEPLOYMENT_TARGET:-}"
      cat "$here"/patches/libnfs/*.patch; } | sha256 | cut -d' ' -f1
}

build() {
    prefix=$1
    want=$(stamp)
    if [ -f "$prefix/lib/libnfs.a" ] && [ "$(cat "$prefix/.niffler-stamp" 2>/dev/null)" = "$want" ]; then
        return 0
    fi
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    unpack "$work"
    rm -rf "$prefix"
    cmake -S "$src" -B "$work/build" \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_C_FLAGS="$HARDEN_CFLAGS" \
        -DBUILD_SHARED_LIBS=OFF -DENABLE_TLS=OFF -DENABLE_KRB5=OFF -DENABLE_RDMA=OFF \
        -DENABLE_MULTITHREADING=OFF -DENABLE_UTILS=OFF -DENABLE_EXAMPLES=OFF \
        -DENABLE_TESTS=OFF -DENABLE_DOCUMENTATION=OFF
    cmake --build "$work/build" --parallel "$(jobs)"
    cmake --install "$work/build"
    test -f "$prefix/lib/libnfs.a"
    test -f "$prefix/lib/pkgconfig/libnfs.pc"
    grep -q LIBNFS_API_V2 "$prefix/include/nfsc/libnfs.h"
    mkdir -p "$prefix/share/licenses/libnfs"
    cp "$src/COPYING" "$src/LICENCE-LGPL-2.1.txt" "$src/LICENCE-BSD.txt" "$prefix/share/licenses/libnfs/"
    echo "$want" > "$prefix/.niffler-stamp"
}

source_archive() {
    mkdir -p "$1"
    out=$(cd "$1" && pwd)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    unpack "$work"
    name="libnfs-$LIBNFS_VERSION-niffler.$LIBNFS_PATCHLEVEL"
    mkdir -p "$src/niffler-patches"
    cp "$here"/patches/libnfs/*.patch "$src/niffler-patches/"
    mv "$src" "$work/$name"
    tar -czf "$out/$name-source.tar.gz" -C "$work" "$name"
}

case "${1:-}" in
    fetch) fetch "${2:?usage: libnfs.sh fetch DIR}" ;;
    build) build "${2:?usage: libnfs.sh build PREFIX}" ;;
    source) source_archive "${2:?usage: libnfs.sh source OUTDIR}" ;;
    *) echo "usage: libnfs.sh fetch DIR | build PREFIX | source OUTDIR" >&2; exit 2 ;;
esac
