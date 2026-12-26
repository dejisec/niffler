# Niffler

[![CI](https://github.com/dejisec/niffler/actions/workflows/ci.yml/badge.svg)](https://github.com/dejisec/niffler/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dejisec/niffler)](https://github.com/dejisec/niffler/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](https://www.rust-lang.org/)

Niffler finds credentials, keys and other secrets on NFS servers. It discovers servers and their
exports, walks the trees, reads files under spoofed AUTH_SYS identities, and matches names and contents
against a rule set. Findings show live in the terminal and go into a SQLite database that you can review
in a local web UI or export. `niffler shell` is an interactive NFS client for exploring shares by hand.

Only use Niffler against systems you are authorized to test.

## Why NFS?

NFSv3 (and NFSv4 with `sec=sys`) authenticates with AUTH_SYS: the client sends a UID and GID and the
server believes it. If you can reach the NFS port you can claim to be any non-root user and read their
files, or root itself when an export has `no_root_squash`.

Niffler automates the tedious parts: finding exports, walking them, choosing which UID to present for
each file, and recognising credentials in what it reads.

## Install

Releases have prebuilt binaries for Linux (x86_64 and arm64) and macOS 11 or later (Intel and Apple
silicon) that need nothing else installed. Set `target` to `x86_64-unknown-linux-musl`,
`aarch64-unknown-linux-musl`, `x86_64-apple-darwin` or `aarch64-apple-darwin`; on macOS, use
`shasum -a 256 -c -` in place of `sha256sum -c -`:

```sh
target=x86_64-unknown-linux-musl
base=https://github.com/dejisec/niffler/releases/latest/download
curl -fsSLO "$base/niffler-$target.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
grep " niffler-$target.tar.gz\$" SHA256SUMS | sha256sum -c -
tar xzf "niffler-$target.tar.gz"
sudo install -m 0755 niffler-*-"$target"/niffler /usr/local/bin/niffler
```

[Installation](https://github.com/dejisec/niffler/wiki/Installation) covers provenance
checks, building from source, shell completions and man pages.

## First scan

Scan one server, or list only the hosts, exports and misconfigurations of a network:

```sh
sudo niffler scan 10.0.0.5
sudo niffler scan 10.0.0.0/24 -m recon
```

Linux NFS servers by default only accept requests from source ports below 1024, which is why these
commands use sudo. On Linux a one-time capability replaces it; see
[Privileged ports and sudo](https://github.com/dejisec/niffler/wiki/Privileged-Ports-and-Sudo).

In a terminal, a scan shows a full-screen dashboard. With `--plain`, or when stdout is redirected, it prints
one line per finding instead ([details](https://github.com/dejisec/niffler/wiki/Terminal-Output)).
Each line has the severity, the location, the rule, the file's size, mode, owner and modification time and,
for content matches, the matched text in context.

```text
RED     10.0.0.5:/srv/app/.env  [EnvFiles]  (59 B, mode 0644, uid 1000, 2026-11-02 14:07 UTC)
RED     10.0.0.5:/srv/app/.env  [CredentialPatterns]  (59 B, mode 0644, uid 1000, 2026-11-02 14:07 UTC)  APP_ENV=prod JWT_SECRET=abcdefgh12345678abcdefgh PORT=8080
```

Severities are Black, Red, Yellow and Green, from directly usable credentials down to context. `-b red`
keeps only Red and Black findings.

Everything goes into `niffler.db` in the current directory (`-d FILE` changes it). The database holds the
secrets that were found, so treat it as loot. Review it in the browser at the URL that `serve`
prints, or export it as CSV, TSV, JSON, JSONL or Markdown:

```sh
niffler serve
niffler export -f csv -o findings.csv
```

To look around an export by hand, open a shell on it:

```sh
sudo niffler shell 10.0.0.5:/srv --uid 1000
```

`-h` lists the everyday options of a command and `--help` lists all of them.

## Documentation

The documentation is in the [wiki](https://github.com/dejisec/niffler/wiki). Some of its pages:

| Page | Contents |
|---|---|
| [Quick Start](https://github.com/dejisec/niffler/wiki/Quick-Start) | Install, first scan, reading and reviewing findings |
| [Installation](https://github.com/dejisec/niffler/wiki/Installation) | Binaries, verification, building from source, completions, man pages |
| [Privileged Ports and Sudo](https://github.com/dejisec/niffler/wiki/Privileged-Ports-and-Sudo) | When a scan needs root, and how to avoid it on Linux |
| [Scanning](https://github.com/dejisec/niffler/wiki/Scanning) | Targets, exclusions, modes, recipes |
| [Exit Codes](https://github.com/dejisec/niffler/wiki/Exit-Codes) | What each code means, `--fail-on` |
| [Web Dashboard](https://github.com/dejisec/niffler/wiki/Web-Dashboard) | Reviewing findings in the browser; [Exporting](https://github.com/dejisec/niffler/wiki/Exporting) writes them to a file |
| [Configuration](https://github.com/dejisec/niffler/wiki/Configuration) | The config file, every setting with its default and range, environment variables |
| [Rules](https://github.com/dejisec/niffler/wiki/Rules) | Severities, how rules run, writing your own |
| [Misconfiguration Checks](https://github.com/dejisec/niffler/wiki/Misconfiguration-Checks) | What is checked, how, and what each result means |
| [Interactive Shell](https://github.com/dejisec/niffler/wiki/Interactive-Shell) | Commands, identities, scripts, shell settings |
| [How It Works](https://github.com/dejisec/niffler/wiki/How-It-Works) | Discovery, connections, walking, UID cycling, the NFSv4 relay |
| [Troubleshooting](https://github.com/dejisec/niffler/wiki/Troubleshooting) | Common errors and surprises, with their fixes |
| [Upgrading from v1](https://github.com/dejisec/niffler/wiki/Upgrading-from-v1) | What to do, renamed flags and config keys |

Changes are listed per version in the [changelog](CHANGELOG.md).

## Development

See [CONTRIBUTING.md](https://github.com/dejisec/niffler/blob/main/CONTRIBUTING.md) for building and
testing. Live tests run against a Docker NFS lab, described in
[lab/README.md](https://github.com/dejisec/niffler/blob/main/lab/README.md).

## License

MIT; see [LICENSE](LICENSE). The web dashboard bundles DM Sans and JetBrains Mono (SIL Open Font
License 1.1) and htmx (0BSD). Release binaries statically link libnfs (LGPL-2.1-or-later, with its
exact source attached to each release), SQLite (public domain) and, on Linux, musl (MIT). Details,
license texts and source locations are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Acknowledgements

Niffler borrows ideas, not code, from two projects. [Snaffler](https://github.com/SnaffCon/Snaffler) does
this for SMB, and its rule engine inspired the one here. [nfsshell](https://github.com/NetDirect/nfsshell)
is the classic interactive NFS client that `niffler shell` is modeled on.
