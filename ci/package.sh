#!/usr/bin/env bash
# Release archive: the binary, man pages, completions and every licence its contents require.
set -euo pipefail
usage='usage: package.sh BIN CRATES_HTML LIBNFS_PREFIX OUTDIR (needs TARGET, VERSION)'
bin=${1:?$usage} crates=${2:?$usage} libnfs=${3:?$usage} out=${4:?$usage}
: "${TARGET:?}" "${VERSION:?}"
abs() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$PWD" "$(basename "$1")"); }
bin=$(abs "$bin")
crates=$(abs "$crates")
libnfs=$(cd "$libnfs" && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")/.."

name="niffler-$VERSION-$TARGET"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
d="$stage/$name"
mkdir -p "$d/licenses" "$d/completions"
install -m 0755 "$bin" "$d/niffler"
"$bin" man "$d/man"
"$bin" completions bash > "$d/completions/niffler.bash"
"$bin" completions fish > "$d/completions/niffler.fish"
"$bin" completions zsh > "$d/completions/_niffler"
install -m 0644 README.md CHANGELOG.md LICENSE THIRD_PARTY_NOTICES.md "$d/"
install -m 0644 static/fonts/OFL.txt "$d/licenses/fonts-OFL-1.1.txt"
install -m 0644 "$crates" "$d/licenses/rust-crates.html"
for f in COPYING LICENCE-LGPL-2.1.txt LICENCE-BSD.txt; do
    install -m 0644 "$libnfs/share/licenses/libnfs/$f" "$d/licenses/libnfs-$f"
done
case "$TARGET" in *-linux-musl) install -m 0644 ci/licenses/musl-COPYRIGHT.txt "$d/licenses/" ;; esac
tv=$(tar --version 2>/dev/null || true)
case "$tv" in
    *"GNU tar"*) owner=(--owner=0 --group=0 --numeric-owner) ;;
    *) owner=(--uid 0 --gid 0 --uname root --gname root) ;;
esac
# COPYFILE_DISABLE stops macOS tar from adding ._* AppleDouble entries.
COPYFILE_DISABLE=1 tar "${owner[@]}" -C "$stage" -czf "$out/niffler-$TARGET.tar.gz" "$name"
