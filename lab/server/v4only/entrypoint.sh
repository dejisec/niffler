#!/usr/bin/env bash
# Extension `v4only`: an NFSv4-only server whose v4 root is a data directory, with a
# child filesystem below it and no MOUNT registration. Registry: lab/REGISTRY.md and the
# V4ONLY_* items in src/testkit/lab.rs; change all three together.
set -euo pipefail
umask 022
kind=${1:?usage: entrypoint.sh kernel|ganesha}
conf=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=/srv/v4

rand_alnum() {
    local s
    s=$(head -c 512 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9')
    printf '%s' "${s:0:$1}"
}
put() {
    install -D -m 0644 -o 0 -g 0 /dev/null "$1"
    printf '%s' "$2" >"$1"
}

install -d -m 0755 "$root" "$root/docs" "$root/child"
# A mount has its own fsid: the child filesystem discovery inventories below the root.
mountpoint -q "$root/child" || lab-mount-ext4 "$root/child"
put "$root/.env" "DB_PASSWORD=$(rand_alnum 16)"$'\n'
put "$root/docs/readme.txt" $'niffler lab fixture\n'
put "$root/child/inner.env" "DB_PASSWORD=$(rand_alnum 16)"$'\n'

install -d /run/rpcbind /var/lib/nfs/v4recovery /var/lib/nfs/ganesha /var/run/ganesha
rpcbind -w

case $kind in
    kernel)
        grep -qw nfsd /proc/filesystems || modprobe nfsd 2>/dev/null || true
        grep -qw nfsd /proc/filesystems || { echo "lab: kernel nfsd unavailable in this kernel" >&2; exit 78; }
        mountpoint -q /proc/fs/nfsd || mount -t nfsd nfsd /proc/fs/nfsd
        cp "$conf/nfs.conf" /etc/nfs.conf
        cp "$conf/exports" /etc/exports
        rm -f /etc/exports.d/*
        exportfs -ra || { echo "lab: exportfs rejected /etc/exports" >&2; exit 79; }
        rpc.nfsd
        # Serves the kernel's export upcalls only: with vers3=n it registers no MOUNT service.
        rpc.mountd
        shutdown() { rpc.nfsd 0 || true; exportfs -ua || true; pkill rpc.mountd || true; pkill rpcbind || true; exit 0; }
        trap shutdown TERM INT
        # Readiness waits out the 10s grace period.
        (sleep 11 && touch /run/lab-ready) &
        while :; do sleep 3600 & wait $!; done
        ;;
    ganesha)
        ganesha.nfsd -F -L STDOUT -f "$conf/ganesha.conf" -N NIV_WARN &
        pid=$!
        trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; exit 0' TERM INT
        (sleep 3 && touch /run/lab-ready) &
        wait "$pid"
        ;;
    *)
        echo "usage: entrypoint.sh kernel|ganesha" >&2
        exit 2
        ;;
esac
