#!/usr/bin/env bash
# usage: lab-mount-ext4 DIR
# Mounts a new, empty 16 MiB ext4 filesystem at DIR. A tmpfs will not do: nfs-ganesha 6 ignores them.
set -euo pipefail
dir=${1:?usage: lab-mount-ext4 DIR}
img=$(mktemp /var/tmp/lab-ext4.XXXXXX)
truncate -s 16M "$img"
mkfs.ext4 -q -F "$img"
# The kernel may pick a loop device newer than this container's /dev.
for n in {0..63}; do
    [[ -e /dev/loop$n ]] || mknod "/dev/loop$n" b 7 "$n"
done
mount -o loop "$img" "$dir"
rmdir "$dir/lost+found"
