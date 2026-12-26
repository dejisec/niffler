#!/usr/bin/env bash
# Docker NFS lab: starts the hostile peers and one NFS server, then runs the
# lab suite (#[ignore = "lab"] tests) in the runner. See lab/README.md.
set -euo pipefail

usage() {
    cat <<'EOF'
usage: lab/run.sh [--server auto|kernel|ganesha] [--valgrind]
                  [--keep] [--shell] [--build-only] [--down] [--purge]
                  [-- <cargo test filter/args>]
       lab/run.sh [--server auto|kernel|ganesha] [--keep] --artifact BIN

  --server      auto (default) tries kernel nfsd, then falls back to nfs-ganesha
  --valgrind    run the NFSv4 unit and lab tests under valgrind memcheck instead
                of the whole suite
  --keep        leave the lab running afterwards
  --shell       open bash in the runner instead of running the suite
  --build-only  build every image and exit
  --down        stop a lab left by --keep and exit
  --purge       also delete the cargo registry and target cache volumes
  --artifact    instead of the runner, scan the main server over NFSv3 and NFSv4 with
                the static Linux release binary BIN (lab/artifact-smoke.sh, busybox)

  The runner uses CARGO_BUILD_JOBS=LAB_JOBS (default: one job per 2 GiB of Docker
  memory, at most one per CPU). Its output is also written to lab/.state/runner.log.
EOF
}

server=auto
keep=0
valgrind=0
shell=0
build_only=0
down=0
purge=0
artifact=
while (($#)); do
    case $1 in
        --server | --artifact)
            (($# >= 2)) || { usage >&2; exit 2; }
            case $1 in
                --server) server=$2 ;;
                *) artifact=$2 ;;
            esac
            shift
            ;;
        --server=*) server=${1#*=} ;;
        --artifact=*) artifact=${1#*=} ;;
        --valgrind) valgrind=1 ;;
        --keep) keep=1 ;;
        --shell) shell=1 ;;
        --build-only) build_only=1 ;;
        --down) down=1 ;;
        --purge) purge=1 ;;
        -h | --help) usage; exit 0 ;;
        --) shift; break ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
case $server in auto | kernel | ganesha) ;; *) usage >&2; exit 2 ;; esac
if [[ -n $artifact ]]; then
    if ((valgrind || shell || build_only || down || $#)); then usage >&2; exit 2; fi
    [[ -f $artifact && -x $artifact ]] || { echo "lab: --artifact $artifact is not an executable file" >&2; exit 2; }
    artifact=$(cd "$(dirname "$artifact")" && pwd)/$(basename "$artifact")
fi

lab_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(dirname "$lab_dir")
state_dir=$lab_dir/.state

RUST_TOOLCHAIN=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$repo_dir/rust-toolchain.toml")
[[ -n $RUST_TOOLCHAIN ]] || { echo "lab: no channel in rust-toolchain.toml" >&2; exit 1; }
export RUST_TOOLCHAIN
export COMPOSE_PROJECT_NAME=${LAB_PROJECT:-niffler-lab}
export LAB_VALGRIND=$valgrind
export LAB_SERVER_KIND=none

# A cargo job (rustc on the lib test crate, or ld with full debuginfo) can take about 2 GiB.
# One per CPU gets a cold build OOM-killed in an 8 GB Docker VM, so jobs are capped by the
# VM's memory, which the NFS servers share.
if [[ -z ${LAB_JOBS:-} ]]; then
    read -r vm_cpus vm_mem < <(docker info --format '{{.NCPU}} {{.MemTotal}}' 2>/dev/null || true)
    if [[ ${vm_cpus:-} =~ ^[0-9]+$ && ${vm_mem:-} =~ ^[0-9]+$ ]]; then
        LAB_JOBS=$((vm_mem / (2 << 30)))
        ((LAB_JOBS <= vm_cpus)) || LAB_JOBS=$vm_cpus
        ((LAB_JOBS >= 1)) || LAB_JOBS=1
    else
        LAB_JOBS=2
    fi
fi
[[ $LAB_JOBS =~ ^[1-9][0-9]*$ ]] || { echo "lab: LAB_JOBS must be a positive integer" >&2; exit 2; }
export LAB_JOBS

files=(-f "$lab_dir/compose.yaml")
for f in "$lab_dir"/extensions/*.yaml; do
    [[ -e $f ]] && files+=(-f "$f")
done
dc() { docker compose --project-directory "$lab_dir" "${files[@]}" "$@"; }
all_profiles=(--profile peers --profile kernel --profile ganesha --profile runner)

# Cache volumes survive so the next run does not refetch crates or rebuild from scratch.
teardown() {
    dc "${all_profiles[@]}" down --remove-orphans >/dev/null 2>&1 || true
    local volumes=("${COMPOSE_PROJECT_NAME}_srv" "${COMPOSE_PROJECT_NAME}_srv-isolated" "${COMPOSE_PROJECT_NAME}_srv-v4only")
    if ((purge)); then
        volumes+=("${COMPOSE_PROJECT_NAME}_cargo-registry" "${COMPOSE_PROJECT_NAME}_target")
    fi
    docker volume rm -f "${volumes[@]}" >/dev/null 2>&1 || true
}

if ((build_only)); then
    dc "${all_profiles[@]}" build
    exit 0
fi
if ((down)); then
    teardown
    exit 0
fi

rm -rf "$state_dir"
mkdir -p "$state_dir"
teardown

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if ((rc != 0)); then
        dc "${all_profiles[@]}" logs --no-color >"$state_dir/compose.log" 2>&1 || true
    fi
    if ((keep)); then
        echo "lab: left running (--keep); stop it with lab/run.sh --down"
    else
        teardown
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Peers start on their own and never trigger the server fallback: a broken
# blackhole or tarpit would silently turn timeout tests into a different failure.
# The artifact smoke test needs only the main server.
if [[ -z $artifact ]] && ! dc --profile peers up -d --build --wait --wait-timeout 60; then
    dc --profile peers logs --no-color >"$state_dir/peers.log" 2>&1 || true
    echo "lab: hostile peers failed to start (see lab/.state/peers.log)" >&2
    exit 1
fi

start_server() {
    local kind=$1 log=$state_dir/nfs-$1.log
    if LAB_SERVER_KIND=$kind dc --profile "$kind" up -d --build --wait --wait-timeout 240; then
        LAB_SERVER_KIND=$kind
        return 0
    fi
    LAB_SERVER_KIND=$kind dc --profile "$kind" logs --no-color "nfs-$kind" >"$log" 2>&1 || true
    tail -n 5 "$log" >&2
    LAB_SERVER_KIND=$kind dc --profile "$kind" rm -sf "nfs-$kind" >/dev/null 2>&1 || true
    return 1
}

case $server in
    auto)
        if ! start_server kernel; then
            reason=$(grep -v '^\s*$' "$state_dir/nfs-kernel.log" | tail -n 1 || true)
            echo "lab: kernel nfsd failed: ${reason:-no log output}; falling back to nfs-ganesha" >&2
            [[ $(uname -s) != Linux ]] || echo "lab: hint: sudo modprobe nfsd" >&2
            start_server ganesha || { echo "lab: nfs-ganesha failed too (see lab/.state/)" >&2; exit 1; }
        fi
        ;;
    *)
        start_server "$server" || { echo "lab: $server server failed (see lab/.state/nfs-$server.log)" >&2; exit 1; }
        ;;
esac
echo "lab: server=$LAB_SERVER_KIND"

if [[ -n $artifact ]]; then
    docker build -q -t niffler-smoke -f "$repo_dir/ci/smoke.Dockerfile" "$repo_dir/ci" >/dev/null
    echo "lab: artifact $artifact"
    if docker run --rm --network "${COMPOSE_PROJECT_NAME}_lab" -e "NFS_TEST_HOST=${LAB_NET:-172.29.53}.10" \
        -v "$artifact:/usr/local/bin/niffler:ro" -v "$lab_dir/artifact-smoke.sh:/smoke.sh:ro" \
        --tmpfs /work niffler-smoke sh /smoke.sh 2>&1 | tee "$state_dir/artifact.log"; then
        echo "lab: PASSED artifact smoke on server=$LAB_SERVER_KIND"
        exit 0
    fi
    echo "lab: FAILED artifact smoke on server=$LAB_SERVER_KIND (log in lab/.state/artifact.log)" >&2
    exit 1
fi

echo "lab: runner with CARGO_BUILD_JOBS=$LAB_JOBS"
start=$SECONDS
if ((shell)); then
    dc --profile runner run --rm --build --entrypoint bash runner "$@" && rc=0 || rc=$?
else
    dc --profile runner run --rm --build -T runner "$@" 2>&1 | tee "$state_dir/runner.log" && rc=0 || rc=$?
fi
if ((rc != 0)); then
    echo "lab: FAILED on server=$LAB_SERVER_KIND ($((SECONDS - start))s, exit $rc; logs in lab/.state/)" >&2
    exit 1
fi
echo "lab: PASSED on server=$LAB_SERVER_KIND ($((SECONDS - start))s)"
