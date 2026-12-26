# Changelog

All notable changes to Niffler are recorded here. Versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

- Upstream libnfs is reviewed up to commit `f81044a`. That commit makes a directory listing fail when the server
  sends a name containing `/`. It is not backported: Niffler already leaves such entries out and keeps the rest
  of the listing.

## [2.0.0] - 2026-12-25

2.0 reworks discovery, walking, scanning, storage, the terminal and web interfaces, and the shell.
Databases, config files and custom rule files from 1.x are not compatible; read "Upgrading from 1.x"
first. The [wiki](https://github.com/dejisec/niffler/wiki) describes the current behaviour
in full.

### Upgrading from 1.x

#### Databases

2.0 uses a new schema and refuses 1.x databases (exit code 2) without touching them. Export what you need
with 1.x first (`niffler export --db old.db -f json > old.json`), then scan into a new file (`-d new.db`).

#### Renamed flags

The old names exit with code 2 and name the new one.

| Command | 1.x | 2.0 |
|---|---|---|
| `scan` | `-o`, `--output` (database) | `-d`, `--db` |
| `shell` | `-o` (database) | `-d`, `--db` |
| `scan` | `-z`, `--generate-config` | `--print-config` |
| `scan` | `--targets` | targets without a flag, or `-t`, `--target` |
| `scan` | `--tui` | `--display tui` |
| `scan` | `--no-tui` | `--plain` |
| `scan` | `--cooldown-secs` | `--health-cooldown` |
| `scan` | `--error-threshold` | `--health-min-samples` |
| `scan` | `--check-subtree-bypass` | `--check-subtree-escape` |
| `scan`, `shell` | `--no-privileged-port` | `--privileged-port never` |
| `scan` | `--nfs-timeout` | `--rpc-timeout` |
| `export` | `--scan-id` | `--scan` |

#### Command line

- `-v` is repeatable (`-v`, `-vv`) and no longer takes a level: `-v debug` and `--verbosity` exit 2. `-q` is
  new. `--log-file` and `RUST_LOG` work for every subcommand, `--version` only without one.
- Numeric flags have a fixed range, and values outside it exit 2. `--max-dir-entries 0` (unlimited) is
  refused; the range is 1 to 100,000,000. `--help` shows the ranges.
- `--max-uid-attempts` (still 5) counts every identity, including `--uid` and the file's owner. 1.x counted
  only harvested UIDs.
- `-i` cannot be combined with targets, `-T` or `-m recon`.
- Excluding a name (`-x`, `-X`) excludes every address it resolves to, and the scan exits 2 if it does not
  resolve. A name target is skipped if any of its addresses is excluded. With `--proxy` nothing is resolved
  locally, so an excluded name excludes only targets given by that name, not its addresses. 1.x compared the
  names and addresses as written.
- Target lists that expand to more than `--max-targets` (default 1,048,576) addresses are refused; raise the
  limit for very large ranges. An empty target or exclusion file is an error.
- `--proxy host:port` without a scheme now resolves names on the proxy, like `socks5h://`; use `socks5://` for
  local resolution. The `socks://` scheme and proxy credentials are refused. With name targets and an excluded
  address, a scan through a proxy is refused unless you pass `--unchecked-proxy-names`.
- `serve` and `export` read `niffler.db` by default and exit 2 when the database doesn't exist; `serve --bind`
  takes an IP address, not a host name.

#### Exit codes

1.x exited 1 for most configuration errors, and 0 for an interrupted scan or a shell script with failed
commands. The codes are now:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | runtime failure, including a scan that found exports to walk but could not mount or list any of them (an export the server refuses to mount does not count), and a shell script with a failed command |
| 2 | usage or configuration error, including an unreadable config or rule file and a missing or 1.x database |
| 3 | only with the new opt-in `--fail-on <level>` (`output.fail_on`), when the scan recorded a finding at or above that level |
| 130 | interrupted |

When several apply, the order is 2, 130, 1, 3, 0. Giving up on a host after `health.max_down_secs` is not a
failure by itself; it is reported in the log and the summary.

#### Config files

Regenerate with `niffler scan --print-config > niffler.toml` and copy your values across; Niffler prints a hint
like this when it sees a 1.x file. Unknown keys are errors, and keys you leave out keep their default. These
keys moved or changed their name:

| 1.x | 2.0 |
|---|---|
| `discovery.targets`, `discovery.target_file`, `discovery.exclude_file`, `walker.local_paths` | same names in `[scope]` |
| `discovery.excludes` | `scope.exclude` |
| `scanner.uid`, `scanner.gid`; `uid_cycle` and `max_uid_attempts` in `[walker]` and `[scanner]` | same names in `[auth]` |
| `discovery.nfs_version` | `nfs.version` |
| `discovery.privileged_port` (`true` or `false`) | `nfs.privileged_port` (`"auto"`, `"always"` or `"never"`) |
| `discovery.proxy`, `walker.max_dir_entries`; `max_connections_per_host` in `[walker]` and `[scanner]` | same names in `[nfs]` |
| `connect_timeout_secs` in `[discovery]`, `[walker]` and `[scanner]` | `nfs.connect_timeout_secs` |
| `nfs_timeout_secs` in `[walker]` and `[scanner]` | `nfs.rpc_timeout_secs` |
| `discovery.discovery_tasks`, `walker.walker_tasks`, `scanner.scanner_tasks` | `tasks` in the same section |
| `walker.walk_retries`, `scanner.scan_retries` | `retries` in the same section |
| `walker.walk_retry_delay_ms`, `scanner.scan_retry_delay_ms` | `retry_delay_ms` in the same section |
| `scanner.check_subtree_bypass` | `discovery.check_subtree_escape` |
| `health.error_threshold` | `health.min_samples` |
| `rules_dir`, `extra_rules` | `rules.dir`, `rules.extra` |
| `generate_config` | removed |

Relative paths resolve against the config file's directory. Flags you pass now override the file (1.x ignored
them with `-c`). Targets on the command line (with or without `-t`), `-T` or `-i` replace the file's targets;
`-x`/`-X` add to its exclusions.

#### Privileged ports and network traces

- `--privileged-port auto|always|never` replaces the always-privileged default. `auto` uses reserved ports only
  as root or, on Linux, with `CAP_NET_BIND_SERVICE`, so non-root runs no longer fail silently against `secure`
  exports. A database, log, export or shell history file created under `sudo` now belongs to the user who ran
  sudo.
- The AUTH_SYS machine name is now `localhost` by default instead of `niffler` (`[nfs] client_name`,
  `--client-name`). NFSv4 connections are made by a relay inside Niffler.
- `no_root_squash` is now tested with ACCESS calls as uid 0 instead of a GETATTR that any user could make.
  These read-only probes run **by default** during discovery and may appear in the server's logs; pass
  `--no-root-squash-probe` (or set `discovery.root_squash_probe = false`) to skip them.

#### Output and exports

- Paths are absolute server paths (`host:/export/dir/file`) everywhere. A local scan records the host as
  `local:<host name>` instead of `local`.
- The plain-text finding line format changed:
  `SEVERITY  host:/path  [Rule]  (size, mode, uid, date)  context`.
- `export -f json` writes one JSON array; use the new `-f jsonl` for one object per line. `-f markdown` is new,
  and TSV output now starts with a header row. JSON, JSONL, CSV and TSV have the same columns, in a fixed
  order; Markdown is a report with one line per finding.
- Columns were renamed: `export_path` is now `export`, `file_path` is `path`, `rule_name` is `rule` and
  `last_modified` is `file_mtime`. `timestamp` and `scan_id` are gone: use `first_seen`, `last_seen`,
  `first_scan_id` and `last_scan_id`. Severities are lowercase (`red`), and `file_mode` is an octal string
  (`0644`) instead of a decimal number. The
  [column list](https://github.com/dejisec/niffler/wiki/Exporting#columns) has the new ones.
- CSV and TSV cells that start like a formula get a `'` prefix, and their control and bidi characters are
  escaped (`--raw` writes CSV cells as stored).
- Scanning into the same database again updates a finding instead of storing it once per scan.
  `--scan all|latest|ID` selects scans.
- Misconfigurations are no longer findings. Every check result is stored per export in its own table, with a
  status (confirmed, indicated, not detected, inconclusive, not applicable) and evidence. Results with a
  severity print as `[misconfig:no_root_squash confirmed]`-style lines and are exported with
  `export --table misconfigs`. The kinds are `no_root_squash` (was `possible_no_root_squash`),
  `insecure_port` (was `insecure_export`), `subtree_escape` (was `subtree_bypass`) and the new `world_export`.

#### Rules

- Rule files are validated strictly at startup, unknown keys included; errors name the rule or the file.
- `exclude_patterns` is gone: use `exclude_values` (tested against the secret) or `exclude_lines` (tested
  against the whole line). Other new keys: `relay_only`, `case_sensitive`, `report` and `override_discard`.
  `context_bytes` is capped at 4096.
- Each `match_location`, action and key is only valid for certain scopes. Relay targets must be content rules;
  one that is not `relay_only` gives a warning, because it runs on every file anyway.
- Name, extension and path patterns match case-insensitively by default; content stays case-sensitive.
- Content rules run on every text file that is read; they no longer need to be listed in a file rule's
  `relay_targets`. The exceptions are `relay_only` rules, and the limits a rule sets with `max_size` or
  `exclude_file_paths`.
- There is no built-in key detector outside the rules any more, and no `KeyMaterial` findings: a `-r`
  replacement set needs its own private-key content rule. A key found by its content is reported Red if it is
  encrypted and Black if not.
- A missing `-r`/`-R` directory is an error.
- The built-in rules were reworked: some names and severities changed, so check scripts that use
  `export --rule` or `-b`, and `-R` rules meant to replace a built-in rule of the same name.
- Share-rule hits are flags stored with the export, not findings; the web dashboard shows them on the Hosts page.

#### Web dashboard

- `serve` prints a URL with an access token; open that URL. Scripts send the token as
  `Authorization: Bearer <token>`; set a fixed one with `--token` or `NIFFLER_TOKEN`. With `--no-auth`, write
  requests need the header `HX-Request: true`.
- A non-loopback `--bind` requires `--allow-remote`; `--no-auth` works on loopback only.
- Views default to the newest scan that has ended, or a running one when none has; recon runs and shell
  sessions are used only when there is no other scan (`scan` parameter to choose). 1.x showed all scans
  together: use `?scan=all` for that.
- Findings sort by severity (`?sort=modified` for the old order). The sort names `rule_name`, `file_size` and
  `file_path` are now `rule`, `size` and `path`.
- `/api/stats` was removed, `/api/hosts/{host}/exports` is now `/api/host-exports?host=<host>`, and
  `/api/export/json` returns an array (`/api/export/jsonl` has one object per line).
- Write requests changed shape: star and review take `starred=true|false` and `reviewed=true|false` instead of
  toggling; bulk actions answer 204, 404 when none of the ids exist and 422 for an invalid tier; notes over
  16,384 characters are refused (413).
- `serve` never creates a database or changes its schema.
- The Hosts page shows exports that were not fully walked, with the reason, and hosts whose exports could not be
  listed. Misconfiguration badges name the check and its status and are coloured by severity
  (`possible_no_root_squash` is now `no_root_squash indicated` or `no_root_squash confirmed`).

#### Shell

- Arguments can be quoted. An unquoted backslash escapes a space, a tab, a quote, a backslash, `;`, `#` or `-`
  and is kept before any other character; quote names that contain backslashes.
- `-c` stops at the first failing command (`--keep-going` to continue) and then exits 1. Errors go to stderr.
  The whole script is checked first, `find` patterns included, and exits 2 on a syntax error before any command
  runs. It also stops with an error once its standard output is closed. A script on stdin runs the same way.
- `get` and `put` no longer overwrite existing files without `-f`, and `mv` refuses to replace an existing file
  or directory without `-f`.
- `put` reads local paths relative to `lcd`, not to the directory Niffler was started in.
- `cat` prints a note instead of a binary file unless you pass `-r`, and stops after 1 MiB (`-m`, or
  `[shell] cat_max_bytes`).
- Without `--nfs-version` the shell tries NFSv3, then NFSv4; 1.x used NFSv3. `version 3` or `version 4`
  remounts the current export when it is mounted over the other version; `version auto` applies from the next
  mount.

#### Installing and building

- Linux archives are static musl builds (`niffler-<arch>-unknown-linux-musl.tar.gz`, previously `-linux-gnu`),
  archive names no longer contain the version, and nothing else needs to be installed. The musl builds resolve
  host names only through `/etc/hosts` and DNS, without NSS modules such as LDAP or mDNS. macOS binaries are not
  notarized: after a browser download run `xattr -d com.apple.quarantine niffler`.
- NFSv4 is the default `nfs4` cargo feature and needs libnfs 8.0 or later; the build refuses anything older.
  libnfs 5.0.2, which Ubuntu 24.04 packages, reads past the end of a malicious server's reply and can return
  Niffler's own memory as a link target. Release binaries from 2.0 on bundle a patched libnfs 8.1.0; the 1.x
  ones were built against the libnfs packaged for the build system. Where only an older libnfs is packaged, use
  a release binary, build libnfs yourself or build with `--no-default-features`, which leaves out NFSv4 and
  libnfs. The minimum Rust version is still 1.95.
- The crate's module layout and public API changed. The library API is not covered by semantic versioning.

### Security

- Web dashboard: access token, `Host` allowlist, cross-origin request checks, Content-Security-Policy
  and security headers (no inline scripts), non-loopback binds refused without `--allow-remote`.
- The database and its WAL files, log files and export files are created with mode 0600. `scan`, `shell` and
  `serve` tighten looser existing database files, and symlinked or foreign-owned output files are refused.
  `export -o` refuses to overwrite the database it reads.
- Names and contents from NFS servers are escaped before they reach the terminal, logs, the dashboard, the
  shell and the CSV, TSV and Markdown exports. JSON and JSONL hold the matched text raw, as does CSV with `--raw`.
- Limits against hostile servers: per-RPC deadlines, reply-size and directory caps
  (`--max-reply-bytes`, `--dir-timeout`, `--max-dir-entries`), bounded decoding, loop detection,
  per-export walk caps, and a kill switch for stuck NFSv4 operations.
- `--proxy` covers NFSv4, discovery and the shell. 1.x sent NFSv4 connections directly, past the proxy.
- An IPv4-mapped IPv6 address (`::ffff:10.0.0.5`), given as a target or returned by DNS, no longer gets
  past an exclusion of its IPv4 form, and excluding the mapped form excludes the IPv4 host.
- NFSv4 needs libnfs 8.0 or later; 1.x passed `pread`/`pwrite` arguments in the pre-6 order, which corrupted
  memory with libnfs 6 and later.
- Release binaries include upstream libnfs fixes for malicious-server bugs (see
  [THIRD_PARTY_NOTICES.md](https://github.com/dejisec/niffler/blob/main/THIRD_PARTY_NOTICES.md)) and are built
  with stack protection and fortified C library calls.
- Releases: least-privilege workflow tokens, actions pinned by commit, a manual approval before
  every publish, draft-then-publish, build provenance attestations.

### Added

- Scan history: findings carry first-seen/last-seen, a scan is recorded as completed, interrupted or failed,
  and the dashboard and exports can be scoped to a scan.
- Targets no longer need `-t`: `niffler scan 10.0.0.0/24`. The shell takes a server and an export in one
  argument: `niffler shell 10.0.0.5:/srv`.
- Targets: `host:/export` (`[v6]:/export` for IPv6), address ranges, and comments after a target in target
  files. `-X` can be repeated. A scan warns when a rule skips an export you named.
- Directory and export rules (`.ssh`, `.aws`, `.kube`, interesting exports) are evaluated; directory
  hits are findings.
- Discovery options: `--probe-concurrency`, `--probe-timeout`, `--max-targets`,
  `--unchecked-proxy-names`.
- Misconfiguration checks with confidence and evidence for every export, including world-open exports;
  `--no-root-squash-probe` to skip the uid-0 probes.
- `scan --fail-on <level>`: exit code 3 when the scan recorded a finding at or above that level, for
  CI.
- Walker and health limits: `--max-dirs-per-export`, `--max-files-per-export`, `--max-queued-dirs`,
  `--max-export-time`, `--health-max-down`.
- `export -f jsonl` and `-f markdown`; `-o`; `--scan`; `--raw`; `--table misconfigs`. `export` says on stderr
  when nothing matched.
- `serve --read-only`, `--token`, `--allow-host`, `--allow-remote`, `--no-auth` (loopback only),
  `--port 0`. Downloads are also available as JSONL and TSV and are named
  `niffler-{all|scan-N|selected}-<time>.<ext>`, `HEAD` works on the export routes, and a third concurrent
  export gets 429. Without write access to the database, `serve` behaves as with `--read-only` and
  says so at startup. Static assets are fingerprinted and revalidate with weak ETags. Severity colours (Black
  near-black with a red edge) and status pills are new. After a stop signal, open requests get 5 seconds to
  finish, then their connections are closed.
- Shell: `readlink`, `lpwd`, `--config`, `-r`/`-R`, `--keep-going`, `squash-test -n`, remote tab
  completion, `~` in local paths, a scan summary, `scan -r` to record findings into the database, and `snaffle`
  on a directory. `[shell]` settings include `history` and `history_file`. `niffler shell --uid-cycle` starts
  the session in `uid auto` mode: a denied read is retried as the file's owner and then as harvested UIDs;
  changes to the export always use the UID you set.
- Shell help: `<command> --help` shows the help of a command, a mistyped command name gets a suggestion, and
  an interactive session starts by saying what is mounted and as whom.
- `niffler completions <SHELL>` prints a completion script and `niffler man <DIR>` writes man pages.
  Release archives contain both.
- `niffler scan --print-config` prints a complete, commented configuration template.
- `--version` (with the commit and the NFS backends); counted `-v`/`-q`; `--log-file`; logging for
  every subcommand.
- `--max-reply-bytes`, `--max-scan-size` and `--read-chunk-size` take sizes such as `64k` or `2M`.
- Terminal: `--display auto|tui|plain`, `--linger`/`--no-linger` (`output.linger`) and a top-findings digest
  after the dashboard.
- Graceful shutdown on SIGTERM, SIGQUIT and SIGHUP, also when the dashboard's terminal goes away, with the scan
  recorded as interrupted. A second Ctrl-C, SIGQUIT or SIGTERM exits immediately; a SIGHUP never does.
- Third-party notices and license texts in release archives.

### Changed

- `-h` for `scan` and `shell` shows the everyday options with examples, and `--help` adds the tuning options,
  allowed ranges, environment variables and exit codes.
- Errors about missing targets, databases, scan IDs, ports and open-file limits say what to do next, and a scan
  that found no NFS server says so. The summary row "Errors" is now "Issues", since it also counts warnings.
- One connection manager, shared by discovery, the walker and the scanner; `--max-connections-per-host` holds
  across all of them and only connectivity errors count against a host's health. A host unreachable for
  `health.max_down_secs` (30 minutes) is given up and reported.
- The walker uses a work queue per export, detects cycles by file system and inode, retries failed
  directories individually and retries denied directories as their owner, then as other UIDs. An export below
  another one is walked by the outer export whenever that walk can reach it: over NFSv3 when both are on the
  same file system or the server exports the outer one with `crossmnt`, over NFSv4 on any file system.
- The classifier decides from names and metadata before reading, and takes context around the accepted match.
- Discovery probes hosts in parallel, uses the MOUNT export list or the NFSv4 pseudo-root as each host
  needs, and records every export, including denied and skipped ones. With `--nfs-version 4`, a
  MOUNT-listed export that cannot be mounted over NFSv4 is reached by a walk of the pseudo-root `/`,
  which skips the exports already walked under their own names.
- The dashboard is shown only when stdout, stderr and the keyboard are terminals; otherwise output is
  plain text. It also opens, and its keys work, when stdin is redirected (`niffler scan -T - < hosts`). With
  `--display tui` and stdout redirected, finding lines still go to stdout. A completed scan keeps the dashboard
  open until you press q, Enter, Esc or Ctrl-C, or press no key for 10 minutes.
- `CLICOLOR_FORCE` is honoured, and `NO_COLOR` everywhere color is used.
- Release builds are optimised for speed instead of size.

### Fixed

- **Scanning**
  - A generated config file loaded with `-c` now runs a scan, and `-t` is honoured alongside `-c`.
  - Non-root scans no longer end with zero files and no error.
  - Piping or redirecting a scan's output no longer starts the dashboard and loses the findings.
  - Local scans work for roots under `/tmp`, `/var/tmp` and similar, and `-i` with a single file.
  - Stopping a scan no longer loses the file-name findings of files it was still reading, as long as the
    database takes them within 2 seconds.
  - A file whose scan task crashes keeps its file-name findings.
  - `your_api_token` placeholders are no longer reported as credentials.
  - SUID and SGID files that also have the sticky bit are reported.
  - An export given by name is scanned even when the server's list leaves it to the walk of the NFSv4 root.
- **Terminal dashboard**
  - Its keys work after a long paste on Linux, and half a key (Alt-[, or a sequence that was cut off) no
    longer freezes it.
  - It shows no Discovery row for a local scan.
  - The `niffler serve --db …` hint quotes the database path, so it also works for a name with spaces or a
    backslash, or one that starts with `-`.
- **Shell**
  - `cat` says when the server ended the data early. `get` and `put` exit 1 when a transfer comes up short.
    For `get`, that is when the server ends the data before the size it still reports; `get -f` then leaves the
    local file alone, and a plain `get` keeps the part. For `put`, it is when the remote file does not have the
    size that was sent; the remote file is kept.
  - `put` refuses the database that the session is recording to, and its side files.
  - `mkdir new/`, `rmdir old/` and `mv old/ x` work, and so do `.` and `..` as the target of `mv` and `put`.
- **Web dashboard**
  - Marking findings under Starred, Unreviewed or Reviewed reloads the list, so Next no longer skips findings
    that were never shown.
  - The first click after typing a search is no longer lost, and Back shows the scan the page is about.
  - Unsaved note text survives sorting, filtering and paging, and the note says when it is not saved.
  - The bulk action bar stays at the bottom of the window and no longer moves the table when it appears.
  - Every page and the expanded row fit the window, phones included, and so does the Actions column from about
    1024 pixels. In narrower windows the tables scroll sideways in their own box.
  - The keys `x`, `e`, `s` and `u` act only on the row that has the focus. Next and Previous go to the top of
    the list, and keyboard focus is kept when the table changes.
  - The Hosts page writes out why an export was not walked and what a misconfiguration check saw, which only
    tooltips showed. An asterisk marks a severity set by an operator.
  - An empty table says whether there are no scans, no findings or no matches. Rule patterns are drawn without
    ligatures, so `-|` and `=>` look as written.
  - The sign-in page follows the light theme. Screen readers hear result counts, selections and copies.
- **Database**
  - `serve`, `export` and the dashboard's summary leave no `-wal`/`-shm` files beside the database, also when it
    is your own and read-only (mode 0400).
  - A scan into a database you may not write to is refused without leaving anything behind. Side files that are
    read-only from an earlier run no longer make `scan`, `shell` and `serve` fail with "database is open
    read-only".
  - Another niffler process that closes a database no longer deletes the `-wal` of a scan or `serve` still using
    it, which could lose findings.
  - `scan`, `shell` and `serve` undo a write that a killed process left unfinished in the `-journal` file.
    `export` and `serve --read-only` say that this is needed. If the database was still being created, only
    `scan` and `shell` undo it.

### Removed

- The `testing` cargo feature and the mockall dependency.
- `/api/stats` in the web dashboard.

### Known issues

- An idle NFSv4 connection is reused for up to 15 s. On a server with a shorter lease (common servers use
  60 to 90 s) the next call on it can fail with `NFS4ERR_EXPIRED`. The file is retried on another
  connection, but may end as failed after its retries.
- A build that links the system's libnfs (8.1 or earlier) sends 16 bytes of its own uninitialised memory with
  the shell's `chmod` and `chown`, and with `put` when it creates a file, over NFSv4; strict servers may refuse
  these. Release binaries include the upstream fix.
- The bundled libnfs carries upstream fixes reviewed up to commit `7b9ab9f`; later upstream changes
  are reviewed before each release and are listed in
  [THIRD_PARTY_NOTICES.md](https://github.com/dejisec/niffler/blob/main/THIRD_PARTY_NOTICES.md) once backported.
- In the shell, the list of names that Tab prints loses its last lines when the prompt and the typed text take
  more than one line. A wider terminal or a shorter path shows them all.
- A server that closes the connection after answering an NFSv4 minor-version mismatch ends that
  connection attempt as a lost connection instead of trying the next minor version. No known server
  does this.
- Under `--nfs-version auto`, nested exports that end up on different NFS versions are walked twice, because
  NFSv3 directories are keyed by file system and inode and NFSv4 directories by path. For `host` and
  `host:/export` together this happens only when the server's two versions do not show the same directory, when
  NFSv4 cannot mount or list the export or sends owner names that have no numeric ID, or when the targets name
  the host two ways (an address and a DNS name).
- When the pseudo-root `/` is added late, to reach an export that cannot be mounted over NFSv4, the exports
  handed to the walker before it are walked under their own names and the others as part of `/`. Each file is
  still filed once per scan, but the export it is filed under can differ between runs, so a rescan into the
  same database can add a second row for it.
- An NFSv4 directory reachable under two paths (aliased exports) is not recognised as the same
  directory across them, so it is walked once per path.
- The walker's own warnings (`walked … with gaps`, `stopped part of the walk at …`) also reach the
  shell's stderr during `scan` and `find`.
- The Linux (musl) binaries are slower than glibc builds: 15 to 25 % in the lab. Measured on arm64 with
  local files, 2 to 8 % for large files or one scanner task, but about twice the time for many small files
  with 12 tasks. mimalloc 0.1.52 was tried and not adopted: still 64 % slower than glibc in that case, 8 to
  47 % slower than today with one task, and about three times glibc's peak memory. x86_64 was not measured.
- Only 64-bit platforms are supported; 32-bit builds with NFSv4 do not compile.

## [1.2.0] - 2026-06-08

### Added

- Interactive NFS client: `niffler shell`.

## [1.1.0] - 2026-06-02

### Changed

- More secret rules, including vendor token formats, and fewer false positives.

## [1.0.0] - 2026-06-01

### Added

- Full-screen dashboard with live progress and a summary report.

## [0.5.0] - 2026-05-18

### Added

- Host exclusion with `--exclude` and `--exclude-file`.

## [0.4.0] - 2026-04-11

### Added

- Connection pooling and parallel directory walking.

### Changed

- Fewer false positives.

## [0.3.0] - 2026-04-03

### Added

- Walker retries after connection loss; more rules.

## [0.2.0] - 2026-04-02

### Added

- Web dashboard (`niffler serve`), SQLite output and `niffler export`.

## [0.1.1] - 2026-03-27

### Fixed

- Duplicate help text; parsing of the UID-cycling flag.

## [0.1.0] - 2026-03-27

First release.

[2.0.0]: https://github.com/dejisec/niffler/compare/v1.2.0...v2.0.0
[1.2.0]: https://github.com/dejisec/niffler/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/dejisec/niffler/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/dejisec/niffler/compare/v0.5.0...v1.0.0
[0.5.0]: https://github.com/dejisec/niffler/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/dejisec/niffler/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/dejisec/niffler/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/dejisec/niffler/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/dejisec/niffler/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/dejisec/niffler/releases/tag/v0.1.0
