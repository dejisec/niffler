# Docker NFS lab

The lab runs Niffler's protocol tests against real NFS servers: kernel nfsd or nfs-ganesha, plus
hostile network peers, on private Docker networks. Tests run inside a Linux runner container that
links the libnfs Niffler ships. Local runs and the CI `lab` job use the same entry point.

The lab's variables, networks, addresses, exports and fixtures are listed in [REGISTRY.md](REGISTRY.md).

## Running the lab

```
lab/run.sh [--server auto|kernel|ganesha] [--valgrind]
           [--keep] [--shell] [--build-only] [--down] [--purge] [-- <cargo test filter/args>]
lab/run.sh [--server auto|kernel|ganesha] [--keep] --artifact BIN
```

Requirements: Docker with compose v2 (Docker Desktop on macOS, or Docker Engine on Linux) and
network access for the image builds and crate downloads. On Linux hosts, kernel nfsd needs the
module: `sudo modprobe nfsd`.

### Options

- `--server auto` (default) starts the kernel nfsd servers and falls back to nfs-ganesha if they fail
  to build, start or become healthy. An explicit `--server` never falls back.
- `--valgrind` runs only the NFSv4 tests, under valgrind memcheck (see [Suites](#suites)).
- `--artifact BIN` starts the servers of the selected kind but no peers and no runner, and scans only
  the main server. It runs `artifact-smoke.sh` in the busybox image from `ci/smoke.Dockerfile`, as root
  on the lab network: the static Linux release binary `BIN` scans the server with `--nfs-version 3` and
  `--nfs-version 4`, must report `secrets/id_ed25519` as BLACK, and exports each database. The
  release workflow runs it for both Linux targets.
- `--keep` leaves everything running and `--down` stops it. Every run first removes whatever a
  previous run left behind.
- `--shell` opens bash in the runner instead of running the suite. `test.sh` has not run at that
  point: run `bash /src/lab/runner/test.sh [filter]` there to build libnfs, write the corpus and run
  the tests.
- `--build-only` builds all the images and exits without starting the lab or running tests.
- `--purge` also deletes the cache volumes described below, before the run and after it (only before
  with `--keep`). `lab/run.sh --down --purge` deletes them without running anything.
- Arguments after `--` are passed to the test binaries, for example `lab/run.sh -- nfs_v3::` or
  `lab/run.sh -- the_server_shows_exactly_the_seeded_tree`. `--valgrind` ignores them, `--shell`
  passes them to bash, and `--artifact` refuses them.

### What a run does

The runner links the release's libnfs: the 8.1.0 tarball pinned in `ci/libnfs.env` plus the upstream
fixes in `ci/patches/libnfs/`, built static and hardened by `ci/libnfs.sh` into `/target/libnfs` when
`test.sh` starts (cached by a stamp, rebuilt when the pin or a patch changes).

It then runs `cargo test --locked --all-features --no-fail-fast -- --ignored --test-threads=1`, so it
runs exactly the `#[ignore = "lab"]` tests, in every test binary even after a failure.

The runner builds with `CARGO_BUILD_JOBS=$LAB_JOBS`. The default is one job per 2 GiB of Docker memory,
at most one per CPU (3 on an 8 GB Docker Desktop VM), and 2 if Docker does not report its size. With one
job per CPU, a cold build of the test binaries outgrows an 8 GB VM and `rustc`/`ld` are OOM-killed. Set
`LAB_JOBS` to override it.

The cargo registry and the runner's `/target` live in named volumes that survive runs, so a second run
only recompiles what changed. The server volumes (`srv`, `srv-isolated`, `srv-v4only`) are deleted
before every run and when the lab stops, and are seeded on every start.

### Exit status and logs

The exit status is 0 if the runner passed, 1 on any failure, 2 on usage errors and 130 on interrupt.

Logs go to `lab/.state/` (gitignored, cleared at the start of each run). A run of the suite writes
`runner.log`, and `--artifact` writes `artifact.log`. Every failed run adds `compose.log`; `peers.log`
appears if the hostile peers failed to start, and `nfs-<kind>.log` if that server did (also when `auto`
then fell back and passed).

### The gate and CI

`ci/gate.sh --lab [--server KIND]` runs the lab after the per-commit gate. It defaults to ganesha, the
server pull requests are tested on; `auto` picks kernel nfsd wherever it starts (Docker Desktop
included).

CI runs the whole suite on ganesha for every pull request and every push to `main`. The weekly run,
releases and manual runs (unless `full` is unticked) add the valgrind run on ganesha and the suite on
kernel nfsd, whose failure does not fail the workflow.

## Layout

```
lab/
  run.sh                  the only entry point
  REGISTRY.md             variables, addresses, exports and fixtures
  compose.yaml            networks, volumes, servers, hostile peers, runners
  extensions/             compose overrides (sorted, all applied)
    control.yaml          lets tests restart the main server's NFS service
    proxy.yaml            SOCKS5 proxy on both networks + the proxy-only server
    v4only.yaml           an NFSv4-only server whose v4 root is a data directory
    host.yaml             publishes the main server's 111/2049/20048 on 127.0.0.1
  artifact-smoke.sh       --artifact: v3 and v4 scans plus exports with a release binary
  proxy/
    Dockerfile            microsocks built from a pinned, checksummed tag on digest-pinned alpine
  server/
    kernel.Dockerfile     nfs-kernel-server + rpcbind
    ganesha.Dockerfile    nfs-ganesha (FSAL_VFS) + rpcbind
    net.Dockerfile        iptables + socat, for the hostile peers
    kernel-entrypoint.sh  exits 78 if the kernel has no nfsd, 79 if exportfs rejects /etc/exports
    ganesha-entrypoint.sh
    lab-ready             healthcheck: NFSv3, NFSv4 and MOUNT registered, export list served
    lab-control           extension `control`: restarts the NFS service on a test's request
    exports, exports.d/   kernel export table and fragments
    nfs.conf              kernel nfsd versions, 10s grace and lease, mountd on 20048
    ganesha.conf, ganesha.d/  10s lease, numeric NFSv4 owners (as kernel nfsd sends for AUTH_SYS)
    seed.sh, seed.d/      generates /srv/nfs at every server start
    v4only/               extension `v4only`: entrypoint (seeds /srv/v4), exports,
                          nfs.conf and ganesha.conf, bind-mounted into the server images
  runner/
    Dockerfile            ARG RUST_TOOLCHAIN
    test.sh               builds the static libnfs, prints the configuration,
                          checks the server answers, writes the
                          detection corpus, runs the suite
                          (or, with LAB_VALGRIND=1, the NFSv4 tests under memcheck)
```

Base images are pinned by digest. Dependabot updates those in `lab/server`, `lab/runner` and `ci`; the
alpine image in `lab/proxy/Dockerfile` is updated by hand. The repository is mounted read-only at
`/src`. Tests write only to TempDirs, to the exports `RW`, `ROOT_SQUASH/pub` and `SECURE/drop`, and to
the control directory `/srv/control`. Runners also mount the `srv` volume, so that `test.sh` can write the
[detection corpus](REGISTRY.md#detection-corpus) and tests can ask `lab-control` for a server restart
(see [Extensions](#extensions)).

## Suites

`tests/live/main.rs` declares one module per suite, except the last row of the table;
`lab/run.sh -- <module>::` runs one of them.
The lab proves only what a real server, a real network peer or a root process can: everything
else is tested without it (see [Tests](../CONTRIBUTING.md#tests) in CONTRIBUTING.md).

| Module | What it proves |
|---|---|
| `nfs_v3`, `nfs_v4` | a client session on each version (shared bodies in `client.rs`): the seeded tree, a 3 MiB read, durable and exclusive writes, attribute changes, uid, groups and squash; on v4 also a read after its 10 s lease lapsed |
| `network` | hosts that drop packets, do not exist or never answer; `SECURE` opens only from a reserved port; a host behind the SOCKS5 proxy, by address and by remote DNS |
| `discovery` | portmapper and mountd; the inventory over v3 and forced v4; check verdicts, which differ per server kind; the `v4only` server |
| `engine` | 300 private homes read as their owners on both versions; nested exports walked once; a server restart in the middle of a v3 and a v4 scan |
| `scan` | the binary as root, as `nobody` over both versions, interrupted, and handing its database to the user who ran sudo |
| `corpus` | the detection corpus on `ROOT_SQUASH/corpus`, scan and enumerate mode |
| `shell` | a session on each version with transfers, links, identities and a version switch; squash verdicts, with no probe file left |
| `nfs::lab` (`src/nfs/lab.rs`) | internal APIs: closed connections free their reserved ports; NFSv4 sessions end cleanly with an open file, over a listing's budget and halfway through a slow one |

`the_server_shows_exactly_the_seeded_tree` (v3 and v4) is also the lab's self-check: it compares
every `INVENTORY` row's type, mode, owner, size and link target, the refusals after squash, the
krb5 export (kernel), the `wide/` and `huge/d` counts, hard links and the nested fsid. A hostile
peer that misbehaves fails the `network` suite.

`lab/run.sh --valgrind` runs, instead of the whole suite, the `nfs::v4::` unit tests and the
`nfs::lab::v4::` and `nfs_v4::` lab tests under valgrind memcheck (`--error-exitcode=99`,
definite leaks are errors, nothing is suppressed), and fails if one of those names matches no test.

## Extensions

The tests named here are in the `live` test binary.

- `control` (`lab/extensions/control.yaml`): sets `LAB_CONTROL_DIR=/srv/control` on the
  main server of either kind, whose entrypoint then runs `lab-control`, and
  `NFS_TEST_CONTROL=/srv/control` on the runner. `Lab::restart_server(outage)` writes
  `request-<id>` (the outage in seconds) into that directory on the shared `srv` volume;
  `lab-control` stops the NFS service (kernel: `rpc.nfsd 0`; ganesha: SIGKILL, and the
  entrypoint starts it again), waits out the outage, starts it, waits until NFSv3 and MOUNT
  answer, and creates `done-<id>`. No port is exposed. Tests:
  `engine::a_server_restart_in_the_middle_of_a_v3_scan_loses_nothing` and its v4 twin.
- `v4only` (`lab/extensions/v4only.yaml`): `nfs-v4only-kernel`/`nfs-v4only-ganesha` (the main server image
  of the selected kind, profile `kernel`/`ganesha`) at lab `.11` with its own `srv-v4only` volume.
  `server/v4only/` is bind-mounted at `/lab-v4only` and its `entrypoint.sh` replaces the image's: it seeds
  `/srv/v4`, mounts the child filesystem and starts rpcbind and the server with the extension's own
  `exports`/`nfs.conf` or `ganesha.conf`. The healthcheck is a TCP connect to 2049 plus the grace-period
  marker. It sets `NFS_TEST_V4ONLY_HOST` for the runner. Registry:
  [The v4only server](REGISTRY.md#the-v4only-server). Test:
  `discovery::a_server_without_mountd_is_scanned_from_its_nfsv4_root`.
- `proxy` (`lab/extensions/proxy.yaml`): `socks5` (profile `peers`, microsocks without
  auth on 1080, healthcheck `nc -z 127.0.0.1 1080`) at lab `.30` and isolated `.30`, and
  `nfs-isolated-kernel`/`nfs-isolated-ganesha` (the main server image of the selected kind, same
  seed and exports, own `srv-isolated` volume) at isolated `.10` with alias `nfs-isolated`. It
  sets `NFS_TEST_PROXY`, `NFS_TEST_PROXY_ONLY_HOST` and `NFS_TEST_PROXY_ONLY_HOSTNAME` for the
  runner. The runner is never on `isolated`, so reaching the proxy-only host or resolving
  `nfs-isolated` proves the tunnel and remote DNS. Test:
  `network::a_host_behind_the_proxy_is_reached_by_address_and_by_name`.
- `lab/extensions/<name>.yaml` are compose override files, applied by `run.sh` in sorted order. An
  extension may add services in profile `peers` (kind-independent) or `kernel`/`ganesha` (server
  variants, one per kind at the same registered address), attach them to `lab`/`isolated` at
  their registered addresses, add variables to `runner` `environment`,
  and give a server variant its own `/srv` volume and bind-mounted `/etc/exports`,
  `/etc/nfs.conf`, `/etc/ganesha/ganesha.conf` or `/usr/local/bin/lab-seed`.
- Main-server additions: `server/seed.d/*.sh` (sourced by `seed.sh` in order),
  `server/exports.d/*.exports` (kernel `/etc/exports.d`) and `server/ganesha.d/*.conf`
  (appended to the ganesha config).
- `host` (`lab/extensions/host.yaml`): publishes the main server's rpcbind (111), nfsd (2049) and mountd
  (20048) on 127.0.0.1 for either kind, so a macOS release binary can scan the lab from the host (see
  [CONTRIBUTING.md](../CONTRIBUTING.md#before-the-release)). The host ports come from
  `LAB_HOST_RPCBIND_PORT`, `LAB_HOST_NFS_PORT` and `LAB_HOST_MOUNTD_PORT`; unset, Docker picks ephemeral
  ports, so every normal run (the file is always applied) leaves the host's own rpcbind or nfsd alone. The
  v4 check needs only `LAB_HOST_NFS_PORT=2049`:
  `LAB_HOST_NFS_PORT=2049 lab/run.sh --server ganesha --keep`, then
  `niffler scan 127.0.0.1 --nfs-version 4 -d lab-v4.db`. Without MOUNT, discovery walks the
  v4 pseudo-root. On kernel nfsd the pseudo directory `/srv/nfs` answers `NFS4ERR_WRONGSEC` (the `KRB`
  export below it), so that walk finds nothing there; ganesha does not export `KRB`. A v3 check also sets
  the other two ports, which needs host ports 111 and 20048 free (macOS keeps 111 for its own rpcbind). It
  adds no runner variables, so `src/testkit/lab.rs` is unchanged.
- Every extension updates [REGISTRY.md](REGISTRY.md) and `src/testkit/lab.rs` in the same commit.

## Implementation checks

Verified on 2026-12-25 with Docker Desktop, linuxkit 7.0.14, arm64.

- Kernel nfsd is built into Docker Desktop's linuxkit kernel (`nfsd` in `/proc/filesystems`), and
  the privileged `nfs-kernel` container serves NFSv3 and NFSv4 from its own network namespace.
  `--server auto` therefore uses kernel nfsd there.
- Kernel nfsd cannot export the container's overlayfs root, which NFSv4 needs as its pseudo-root
  (mountd's synthesized `/` export was negative, and every v4 mount failed with NOENT).
  `nfs.conf` sets `[exports] rootdir=/lab-root`, a tmpfs holding an rbind of `/srv`, so the export
  namespace starts there while clients still use `/srv/nfs/...` paths for v3 and v4.
- Ubuntu 26.04 ships nfs-ganesha 6.5. `PrivilegedPort = true` is accepted and enforced, as
  `secure` is by kernel nfsd.
- Both servers export the ext4 loop mount `nested` (kernel with `fsid=7001`, ganesha FSAL_VFS). It was
  a tmpfs until nfs-ganesha 6, whose FSAL_VFS ignores tmpfs mounts and drops the export.
- `exportfs` accepts `sec=krb5` without a KDC; the export is listed, its root answers GETATTR, and
  AUTH_SYS lookups below it are refused. ganesha does not export `KRB`.
- `seq` in the image (uutils, not GNU) produces `big.bin` byte-identical to `lab::big_bin_bytes()`.

## Known failures

- Both servers: an NFSv4 connection idle for longer than the 10 s lab lease can fail its next call with
  `NFS4ERR_EXPIRED`. Pooled connections are reused for up to 15 s (`IDLE_LIMIT`), so they can hit this.
  Real servers default to 60 to 90 s leases. This is listed under "Known issues" in [CHANGELOG.md](../CHANGELOG.md).
- A listing longer than the lease is not a problem: after one 42 s listing of `HUGE/d` (40 ms netem) the
  next read worked on ganesha 4.3, on 6.5 and on kernel nfsd.

## Troubleshooting

- `lab: hostile peers failed to start`: see `lab/.state/peers.log`. The blackhole needs iptables
  in the Docker VM; the tarpit needs nothing special. Peers never trigger the server fallback.
- `lab: kernel nfsd failed: …` (`--server auto`, which then uses ganesha) or `lab: kernel server failed`
  (`--server kernel`, which stops): see `lab/.state/nfs-kernel.log`. `kernel nfsd unavailable in this
  kernel` (container exit 78) means the kernel has no nfsd: on Linux, `sudo modprobe nfsd`. `exportfs
  rejected /etc/exports` is exit 79.
- `Pool overlaps with other one on this address space`: another network uses `172.29.53.0/24`.
  Set `LAB_NET` and `LAB_ISOLATED_NET` to free `/24` prefixes.
- A lab left by `--keep` or a killed run: `lab/run.sh --down` (the next run also removes it).
