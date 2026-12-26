#!/bin/sh
# POSIX (also runs in busybox): version contract, help, a local scan and an export.
set -eu
n=${NIFFLER:?}
w=${WORK:?}
fail() { echo "smoke: $*" >&2; exit 1; }

[ "$("$n" -V)" = "niffler ${VERSION:?}" ] || fail "-V does not print 'niffler $VERSION'"
long=$("$n" --version)
case "$long" in "niffler $VERSION"*) ;; *) fail "--version does not start with 'niffler $VERSION'" ;; esac
case "$long" in *"commit: ${NIFFLER_GIT_SHA:?}"*) ;; *) fail "--version lacks 'commit: $NIFFLER_GIT_SHA'" ;; esac
case "$long" in *"nfs4: libnfs API v2"*) ;; *) fail "--version lacks 'nfs4: libnfs API v2'" ;; esac
"$n" --help >/dev/null
"$n" completions bash > "$w/niffler.bash"
grep -q 'privileged-port' "$w/niffler.bash" || fail "the bash completions lack an option of scan"
"$n" man "$w/man"
[ -s "$w/man/niffler.1" ] && [ -s "$w/man/niffler-scan.1" ] || fail "man wrote no pages"
"$n" scan -i "$w/root" --plain -d "$w/smoke.db" > "$w/out.txt"
grep -q '^BLACK ' "$w/out.txt" || fail "no BLACK finding for the unencrypted ed25519 key"
"$n" export --db "$w/smoke.db" -f csv -o "$w/out.csv"
[ $(( $(wc -l < "$w/out.csv") )) -ge 2 ] || fail "export has no data rows"
echo "smoke: ok"
