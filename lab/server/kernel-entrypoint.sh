#!/usr/bin/env bash
set -euo pipefail
nfsd_available() { grep -qw nfsd /proc/filesystems; }
nfsd_available || modprobe nfsd 2>/dev/null || true
nfsd_available || { echo "lab: kernel nfsd unavailable in this kernel" >&2; exit 78; }
mountpoint -q /proc/fs/nfsd || mount -t nfsd nfsd /proc/fs/nfsd
install -d /var/lib/nfs/v4recovery /run/rpcbind
lab-seed /srv
# Kernel nfsd cannot export the overlayfs container root, which NFSv4 needs as its
# pseudo-root. nfs.conf's rootdir moves the export namespace onto this tmpfs, so
# clients still see /srv/nfs/... and v4 mounts by real path keep working.
mountpoint -q /lab-root || { install -d /lab-root && mount -t tmpfs -o size=1m,mode=0755 lab-root /lab-root; }
install -d /lab-root/srv
mountpoint -q /lab-root/srv || mount --rbind /srv /lab-root/srv
rpcbind -w
exportfs -ra || { echo "lab: exportfs rejected /etc/exports" >&2; exit 79; }
rpc.nfsd
rpc.mountd
[[ -z ${LAB_CONTROL_DIR:-} ]] || lab-control "$LAB_CONTROL_DIR" kernel &
shutdown() { rpc.nfsd 0 || true; exportfs -ua || true; pkill rpc.mountd || true; pkill rpcbind || true; exit 0; }
trap shutdown TERM INT
# Readiness waits out the 10s grace period so v4 OPENs are not refused with NFS4ERR_GRACE.
(sleep 11 && touch /run/lab-ready) &
while :; do sleep 3600 & wait $!; done
