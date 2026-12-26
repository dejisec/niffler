# Lab registry

This is the single source of truth for the variables, networks, addresses, exports and fixtures of the
[Docker NFS lab](README.md). `src/testkit/lab.rs` carries the same data, and `lab/server/seed.sh` creates
it. A change to the lab updates all three in one commit. The tests
`the_portmapper_and_mountd_name_every_service_and_export` and
`the_server_shows_exactly_the_seeded_tree` fail when the server drifts from the registry.

## Environment

The variables that configure `lab/run.sh` itself are `LAB_NET`, `LAB_ISOLATED_NET` and `LAB_PROJECT` (below),
`LAB_JOBS` (see [What a run does](README.md#what-a-run-does)) and `LAB_HOST_RPCBIND_PORT`, `LAB_HOST_NFS_PORT` and
`LAB_HOST_MOUNTD_PORT` (see [Extensions](README.md#extensions)).

Compose sets these variables for the runner, except the two that `test.sh` sets. Lab tests read them only
through `Lab::from_env()` and `Lab::corpus()` in `src/testkit/lab.rs`: `ci/hygiene.sh` refuses
`NFS_TEST_*` and `NFS_LAB_*` names in any other Rust file under `src/` and `tests/`. Both functions panic
on a missing variable instead of skipping, and `from_env()` also on a malformed one.

| Variable | Value | Required | Meaning |
|---|---|---|---|
| `NFS_LAB_SERVER` | `kernel` \| `ganesha` | yes | which server implementation runs |
| `NFS_LAB_CORPUS` | `/srv/nfs/rootsquash/corpus` | set by `test.sh` | the detection corpus, a server path (`Lab::corpus`) |
| `NFS_LAB_CORPUS_EXPECT` | `$CARGO_TARGET_DIR/corpus-expect.jsonl` | set by `test.sh` | its expectations, one JSON line per file and per directory with hits |
| `NFS_TEST_HOST` | `${LAB_NET}.10` | yes (IP) | main server |
| `NFS_TEST_HOSTNAME` | `nfs-server` | yes | Docker DNS alias of the main server (either kind) |
| `NFS_TEST_UNREACHABLE` | `${LAB_NET}.250` | yes | unassigned: connect fails with EHOSTUNREACH after about 3 s, so use a longer connect timeout |
| `NFS_TEST_BLACKHOLE` | `${LAB_NET}.251` | yes | SYNs dropped: connect hangs until the caller's timeout |
| `NFS_TEST_TARPIT` | `${LAB_NET}.252` | yes | accepts on 111/2049/20048 and never replies |
| `NFS_TEST_PROXY` | `socks5://${LAB_NET}.30:1080` | yes, from extension `proxy` | SOCKS5 proxy, on both networks |
| `NFS_TEST_PROXY_ONLY_HOST` | `${LAB_ISOLATED_NET}.10` | yes, from extension `proxy` | server reachable only through the proxy |
| `NFS_TEST_PROXY_ONLY_HOSTNAME` | `nfs-isolated` | yes, from extension `proxy` | resolvable only by the proxy (proves remote DNS) |
| `NFS_TEST_V4ONLY_HOST` | `${LAB_NET}.11` | yes, from extension `v4only` | NFSv4-only server, `fsid=0` data root |
| `NFS_TEST_CONTROL` | `/srv/control` | yes, from extension `control` | request directory of `lab-control` (`Lab::restart_server`) |
| `NFS_TEST_EXPORT` | `/srv/nfs/fixtures` | informational | for manual runs (`--shell`); tests use `lab::FIXTURES` |

Defaults: `LAB_NET=172.29.53`, `LAB_ISOLATED_NET=172.29.54`. Override both on a subnet clash;
compose and the registry derive every address from them. `LAB_PROJECT` overrides the compose
project name (default `niffler-lab`), so two checkouts can run labs side by side if they also use
different subnets.

## Networks and addresses

| Network | Subnet | Dynamic range | Attached |
|---|---|---|---|
| `lab` | `${LAB_NET}.0/24` | `.128/26` (runners) | servers, hostile peers, proxy, runners |
| `isolated` | `${LAB_ISOLATED_NET}.0/24`, `internal: true` | `.128/26` | proxy and the proxy-only server; never runners |

| Address | Service |
|---|---|
| lab `.10` (alias `nfs-server`) | main server, `nfs-kernel` or `nfs-ganesha` (only one runs) |
| lab `.11` | `nfs-v4only` |
| lab `.12`–`.29` | reserved for further server variants |
| lab `.30`, isolated `.30` | `socks5` |
| lab `.31`–`.39` | reserved for further peers |
| isolated `.10` (name `nfs-isolated`) | proxy-only server |
| lab `.250` / `.251` / `.252` | unreachable / blackhole / tarpit |

Runners have `NET_ADMIN` and `iproute2`, so a test can add `tc netem` delay to its own interface
(`testkit::lab::Netem`, removed when the guard drops).
Runners also set `net.ipv4.ip_unprivileged_port_start=1024`: Docker 20.10+ lowers it to 0 in every
container (moby#41030), so without it a non-root process could bind reserved ports and the
non-root test in the `scan` suite would prove nothing. It asserts the value.

## Exports

These are the exports of the main server. All of them live under `/srv/nfs` on the named volume `srv`
(ext4 in the Docker Desktop VM and on GitHub runners; overlayfs is not exportable). `nested` is an
ext4 loop mount made by the seed. Every export root also gets the baseline: `private/` (0:0 0700, holding `note.txt`
0:0 0600), `secret` (0:0 0600) and `owned/` (0755, holding `u1000.txt` 1000:1000 0600 and `u1001.txt`
1001:1001 0600).

| Const (`testkit::lab`) | Path | kernel `/etc/exports` options | ganesha | Purpose |
|---|---|---|---|---|
| `FIXTURES` | `/srv/nfs/fixtures` | `ro,insecure,no_root_squash,no_subtree_check,crossmnt` | RO, No_Root_Squash | the seeded fixture tree for scans and reads (all) |
| `NESTED` | `/srv/nfs/fixtures/nested` | `ro,insecure,no_root_squash,no_subtree_check,fsid=7001` (ext4 loop mount) | separate EXPORT | crossmnt submount with its own fsid; nested-export dedup |
| `RW` | `/srv/nfs/rw` (root 1777) | `rw,insecure,no_root_squash,no_subtree_check` | RW, No_Root_Squash | write round trips; "norootsquash" |
| `ROOT_SQUASH` | `/srv/nfs/rootsquash` | `rw,insecure,root_squash,anonuid=65534,anongid=65534,no_subtree_check` | RW, Root_Squash | `pub/` 1777, `priv/` 1000:1000 0700 (`secret.txt` 0600); "squashed"; `corpus/`, written by the runner |
| `ALL_SQUASH` | `/srv/nfs/allsquash` | `ro,insecure,all_squash,anonuid=65534,anongid=65534,no_subtree_check` | RO, All_Squash | all_squash with 0600 files |
| `RO` | `/srv/nfs/ro` | `ro,insecure,no_root_squash,no_subtree_check` | RO, No_Root_Squash | read-probe verdict |
| `SECURE` | `/srv/nfs/secure` | `rw,secure,root_squash,no_subtree_check` | RW, Root_Squash, `PrivilegedPort = true` | secure-port detection, privileged Auto; `drop/` 0777 |
| `SUBTREE_CHECK` | `/srv/nfs/subtree_on` | `ro,insecure,no_root_squash,subtree_check` | RO (no equivalent) | subtree-escape "NotDetected" |
| `HOME` | `/srv/nfs/home` (root 1000:1000 0700) | `ro,insecure,root_squash,no_subtree_check` | RO, Root_Squash | harvest of the root's owner (1000:1000); only that owner can list it |
| `TMP` | `/srv/nfs/tmp` | `ro,insecure,no_root_squash,no_subtree_check` | RO, No_Root_Squash | root squash check on an export named `/tmp` |
| `HUGE` | `/srv/nfs/huge` | `ro,insecure,no_root_squash,no_subtree_check` | RO, No_Root_Squash | `d/` with 50,000 empty `fNNNNNN` + `zz.env` |
| `ENGINE` | `/srv/nfs/engine` | `ro,insecure,root_squash,no_subtree_check` (`exports.d/50-engine.exports`) | RO, Root_Squash (`ganesha.d/50-engine.conf`) | engine fixtures, below |
| `ENGINE_NESTED` | `/srv/nfs/engine/nested` | as `ENGINE`, same filesystem | as `ENGINE` | nested export of the same filesystem: walked once, by `ENGINE` in a discovered scan |
| `KRB` | `/srv/nfs/krb` | `ro,insecure,sec=krb5,no_subtree_check` | not exported | AUTH flavor refusal; kernel only |

All kernel lines also carry `sync`. ganesha `EXPORT_DEFAULTS` set `SecType = sys`,
`Transports = TCP`, `Protocols = 3, 4`, `Anonymous_Uid = 65534` and `Anonymous_Gid = 65534`, and
`Pseudo` equals `Path` for every export. Neither server uses `fsid=0`: it would make one export the
v4 pseudo-root and break v4 mounts by real path.

## Fixture tree

`FIXTURES` is `/srv/nfs/fixtures`. Secret values are generated per run from `/dev/urandom`, so `seed.sh`
contains no token-shaped literals. Tests assert path, rule and triage, never secret values.
`testkit::lab::INVENTORY` lists every row below with its owner, mode and, where fixed, size.

| Path (relative to `FIXTURES`) | Owner / mode | Purpose |
|---|---|---|
| `readme.txt` | 0:0 0644 | `lab::FILE`; exact content `LAB_FILE_CONTENT` |
| `secrets/.env`, `secrets/id_ed25519`, `secrets/known_hosts`, `secrets/README` | 0:0 0644 | Red, Black, Yellow, Green |
| `secrets/app.log` | 0:0 0644 | clean log, fully scanned: no finding (LogFileExtensions is IfUnscanned) |
| `secrets/id_rsa_enc` | 0:0 0644 | encrypted OpenSSH key |
| `secrets/.aws/credentials` | 0:0 0644 | generated `AKIA…` + secret |
| `keys/pgp_plain.asc`, `keys/pgp_enc.asc` | 0:0 0644 | PGP secret keys without/with passphrase |
| `home/alice/` (+ `.ssh/id_ed25519` 0600, `.bash_history` with `mysql -p…` 0600) | 1000:1000 0700 | UID cycling |
| `home/bob/notes.txt` | 1001:1001 dir 0700 / file 0600 | second owner |
| `home/carol/notes.txt` | 1004:1004 dir 0750 / file 0640 | group access, aux gids |
| `home/devin/.env`, `home/sysadmin/creds.txt` | 1002 / 1003, 0755/0644 | StartsWith `/dev`, `/sys` must not prune |
| `devops/deploy.env`, `runbooks/db.txt` | 0:0 0644 | the same regression at export root (`/dev…`, `/run…`) |
| `locked/secret.txt` | 1005:1005 dir 0700 / file 0600 | EACCES dir, owner-UID fallback |
| `big/large.txt` | 3 MiB, secret at 2 MiB | `max_scan_size` |
| `big.bin` | 0:0 0644, `BIG_BIN_LEN` = 3 MiB + 17 bytes, deterministic | large read, pread ABI, EOF; compared against `lab::big_bin_bytes()` |
| `link -> big.bin`, `dangling -> nowhere` | symlinks | readlink, lstat semantics |
| `binary/blob.bin` | `password=…\0\1\2` + 512 random bytes | binary skip |
| `utf16/creds.txt`, `utf16/creds.ps1` | BOM + UTF-16LE `password=…` / `$password = "…"` | UTF-16 decoding |
| `deep/d01/…/d60/deep.env` | 60 levels | deeper than `max_depth` 50 |
| `wide/` | 20,000 empty `fNNNNN.txt` + `zz.env` (`WIDE_ENTRIES` = 20,001) | big directory, finding in the last entry |
| `loop/self -> .`, `loop/parent -> ..`, `loop/abs -> /etc/shadow` | symlinks | never followed client-side |
| `links/a.env`, `links/b.env` | hard links | `(fsid, fileid)` visited semantics |
| `names/` | 0:0 0644 | hostile names: `esc\e[31mred.env`, `rtl‮vne.txt`, `nl\nname.env`, `name-\xff\xfe` (non-UTF-8), `evil\e]0;pwn\a`, `a\ncurl evil\|sh`, `"><img src=x onerror=1>.pem`, `=HYPERLINK("x","y").env`, `x\n# Owned.env`; `ansi.log` whose content holds `\e[2J` |
| `node_modules/pkg/.env` | 0:0 0644 | DiscardBoringDirs: must NOT be reported |
| `shell/` | 0:0 | `Q3 Passwords.txt`, `secret.env`, `link-to-secret -> secret.env`, `escape-link -> /etc/passwd`, `.ssh/id_rsa` (dir and key 1000:1000, 0700/0600), `.git/config` with a generated token URL, `big.txt` (5 MiB, secret in the first KiB) |
| `nested/` | ext4 loop mount, `fsid=7001` | `inner.env` (Red), `readme.txt` |
| baseline | see above | root-owned private objects plus 1000/1001-owned 0600 files |

`=HYPERLINK("http://x","y")` is not a legal filename (the `/`), so the lab uses
`=HYPERLINK("x","y").env`. Other exports hold only their purpose files plus the baseline:
`secure/{readme.txt, secret.env, drop/}`, `allsquash/{readme.txt, creds.env}`, `ro/readme.txt`,
`subtree_on/readme.txt`, `tmp/readme.txt`, `home/alice/.ssh/id_ed25519` (1000, 0700/0600), and
`krb/readme.txt`.

## Engine tree

`ENGINE` is `/srv/nfs/engine`, seeded by `server/seed.d/50-engine.sh`.

| Path (relative to `ENGINE`) | Owner / mode | Purpose |
|---|---|---|
| `homes/u1000` … `homes/u1299` (`ENGINE_HOMES`) | each its uid, dir 0700, files 0600 | `.bash_history` (`ls -la`) and `.env` (`DB_PASSWORD=…`): owner fallback at scale |
| `nested/` (`ENGINE_NESTED`) | 0:0 0755 | `inner.env` (Red), `readme.txt`, plus its own baseline |
| `loop/a -> ..`, `loop/up.env -> ..` | symlinks | never followed; `up.env` is classified by name |
| `logs/app.log` | 0:0 0644 | a line, a 4 KiB zero block, a `password=…` line: NUL holes do not make it binary |
| baseline | see above | the squashed root cannot search `private/` or read `secret` |

`INVENTORY` lists the first and the last home; the `engine` suite checks all 300.

## The v4only server

The [`v4only` extension](README.md#extensions) runs one NFSv4-only server of the selected kind at lab
`.11` (`NFS_TEST_V4ONLY_HOST`), on its own `srv-v4only` volume (ext4, like `srv`). Neither kind registers
MOUNT with its portmapper (kernel `vers3=n`: `rpc.mountd` only serves the kernel's export upcalls; ganesha
`Protocols = 4`), so discovery can only walk the NFSv4 root. Paths are as an NFSv4 client sees them.

| Const (`testkit::lab`) | Path | kernel `/etc/exports` options | ganesha | Contents |
|---|---|---|---|---|
| `V4ONLY_ROOT` | `/` (`/srv/v4`) | `ro,insecure,no_root_squash,no_subtree_check,crossmnt,fsid=0` | `Pseudo = /`, RO, No_Root_Squash | `.env` (`V4ONLY_ENV`, `DB_PASSWORD=…`), `docs/readme.txt` (`LAB_FILE_CONTENT`), all 0:0 0644 |
| `V4ONLY_CHILD` | `/child` (`/srv/v4/child`, ext4 loop mount) | `ro,insecure,no_root_squash,no_subtree_check,fsid=7101` | `Pseudo = /child`, RO, No_Root_Squash | `inner.env` (`V4ONLY_CHILD_ENV`, `DB_PASSWORD=…`) |

The child is a mount so it has its own fsid. Kernel nfsd reports the `fsid=0` root's fsid as
(0, 0).

## Detection corpus

The corpus is in `ROOT_SQUASH/corpus`. The server images have no Rust toolchain, so before the suite
`test.sh` runs the example `write_detection_corpus` through the runner's `srv` mount:

```
cargo run --locked --all-features --example write_detection_corpus -- \
    "$NFS_LAB_CORPUS" --chown --expect-json "$NFS_LAB_CORPUS_EXPECT"
```

`--valgrind` runs write no corpus, and `--shell` writes none until `test.sh` is run there. The cases come
from `tests/detection_corpus/corpus.rs` (real formats, about 150 files, tokens assembled at run time),
with each case's owner and mode. The root-only (0600, uid 0) cases are unreadable through `root_squash`,
so their IfUnscanned name baselines must survive. The writer also routes every file the way a scan of the
corpus does and writes the scan and enumerate expectations, plus the directory hits the walker reports
(both modes).

The tree is written once per server start: a complete one is marked by `.corpus-complete` and only
its expectations are written again, so nothing ganesha may have cached is rewritten. It is not in
`INVENTORY`. The `corpus` suite scans the lab with
`--nfs-version 3` in `scan` and `enumerate` mode and asserts that the corpus findings equal the
expectations exactly. `tests/rules.rs` checks the same expectations locally against
the static ones in the corpus module.
