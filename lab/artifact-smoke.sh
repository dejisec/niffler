#!/bin/sh
# Run by lab/run.sh --artifact in a busybox container on the lab network: the release binary
# scans the main server over NFSv3 and NFSv4, then exports.
set -eu
: "${NFS_TEST_HOST:?run via lab/run.sh --artifact}"
fixtures=/srv/nfs/fixtures/secrets
fail() { echo "artifact-smoke: $*" >&2; exit 1; }
niffler -V
for v in 3 4; do
    start=$(date +%s)
    niffler scan "$NFS_TEST_HOST" --nfs-version "$v" --plain -d "/work/v$v.db" > "/work/v$v.out" \
        || fail "scan --nfs-version $v exited $?"
    echo "artifact-smoke: v$v scan took $(($(date +%s) - start))s"
    grep -q "^BLACK .*$fixtures/id_ed25519" "/work/v$v.out" || fail "v$v: no BLACK finding for secrets/id_ed25519"
    niffler export --db "/work/v$v.db" -f csv -o "/work/v$v.csv"
    grep -q "$fixtures/.env" "/work/v$v.csv" || fail "v$v: export lacks secrets/.env"
done
echo "artifact-smoke: ok"
