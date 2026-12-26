#!/usr/bin/env bash
set -euo pipefail
install -d /run/rpcbind /var/lib/nfs/ganesha /var/run/ganesha
lab-seed /srv
cat /etc/ganesha/ganesha.conf /etc/ganesha/ganesha.d/*.conf > /run/ganesha.conf 2>/dev/null \
  || cp /etc/ganesha/ganesha.conf /run/ganesha.conf
rpcbind -w
start_ganesha() {
    ganesha.nfsd -F -L STDOUT -f /run/ganesha.conf -N NIV_WARN &
    echo $! >/run/ganesha.pid
}
start_ganesha
shutdown() {
    local pid
    pid=$(cat /run/ganesha.pid)
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    exit 0
}
trap shutdown TERM INT
(sleep 3 && touch /run/lab-ready) &
[[ -z ${LAB_CONTROL_DIR:-} ]] || lab-control "$LAB_CONTROL_DIR" ganesha &
# ganesha outlives its exit only for a restart lab-control asked for (extension `control`).
while :; do
    rc=0
    wait "$(cat /run/ganesha.pid)" || rc=$?
    [[ -e /run/lab-restart ]] || exit "$rc"
    while [[ -e /run/lab-restart ]]; do sleep 0.1; done
    start_ganesha
done
