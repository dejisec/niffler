# Contributing to Niffler

## Build

- The toolchain comes from `rust-toolchain.toml` (rustup installs it on first use, with clippy and
  rustfmt). The minimum supported Rust version is `rust-version` in `Cargo.toml` (1.95), checked in CI
  with `cargo +1.95 check --locked --all-targets --all-features`.
- NFSv4 (the default `nfs4` feature) needs a C compiler, pkg-config and the libnfs 8.0 or later
  headers: `brew install libnfs pkgconf` on macOS. Debian and Ubuntu package an older libnfs, which
  the build refuses; build the pinned one with `sh ci/libnfs.sh build "$PWD/target/libnfs"` (needs
  cmake and curl) and export `PKG_CONFIG_LIBDIR="$PWD/target/libnfs/lib/pkgconfig" LIBNFS_STATIC=1`.
  `cargo build --no-default-features` builds NFSv3 only and never runs pkg-config.
- `cargo build --locked`. Builds and tests always use `--locked`; update `Cargo.lock` on purpose.
- Release-style static builds: `TARGET=aarch64-apple-darwin ci/build-macos.sh build` on a Mac, and
  `TARGET=<arch>-unknown-linux-musl ci/build-linux-musl.sh build` (Docker) for Linux, where `<arch>` is
  the architecture of the Docker host, for example `aarch64` on Apple Silicon. Both build the pinned,
  patched libnfs from `ci/libnfs.env` and `ci/patches/libnfs/` with `ci/libnfs.sh`.
- `VERSION=<version> NIFFLER_GIT_SHA=<sha> ci/check-binary.sh BIN` checks such a binary on the OS it is
  for: its linkage, then a smoke test (which needs Docker on Linux). `<sha>` is the commit as
  `niffler --version` prints it: the first 12 characters of `HEAD`, unless `NIFFLER_GIT_SHA` was set for the
  build. `ci/check-binary.sh --static-only BIN`
  skips the smoke test.
- Only 64-bit targets are built. The NFSv4 shim's layout asserts (`align_of == 8`) fail to compile
  on a 32-bit target such as i686; they have to change before one is added.

## Checks before every commit

`ci/gate.sh` runs them in order and stops at the first failure (about a minute once built):

- `cargo fmt --all --check`
- `ci/hygiene.sh`: no ignored files under source directories, every dev-dependency used, only
  `#[ignore = "lab"]`, per-test `TempDir`s, workflow actions pinned to a commit, checkouts that
  keep no credentials
- `shellcheck` and `actionlint`, when installed
- `cargo clippy --locked --all-targets --all-features -- -D warnings`
- `cargo test --locked --all-features`, which also fails when a test leaves a file in the temporary
  directory or changes the git tree. A warning follows when the tests ran for more than 10 s.

`ci/gate.sh --full` adds clippy, the tests and a pkg-config-free check without the `nfs4` feature,
the minimum Rust version, the docs, `cargo deny` and the release scripts' self-test. It also needs the
Rust 1.95 toolchain, `cargo-deny` and `jq`.
`ci/gate.sh --lab [--server auto|kernel|ganesha]` then runs the lab (default ganesha, as on pull
requests). Logs are in `target/gate/` until the gate passes.

CI runs on Linux only. On macOS, `ci/gate.sh` on a Mac is the check before a commit, and the Release workflow
runs the tests on both macOS targets.

In CI, pull requests and `main` run one lab job. The weekly run, a manual run (unless `full` is unticked)
and every release also run the lab under valgrind and on kernel nfsd, and the tests without `nfs4`. Start
the CI workflow by hand after a change to the NFSv4 shim or the libnfs pin.

A global gitignore can silently drop new files (a `[Bb]in/` pattern catches `src/bin/`). The repo
`.gitignore` re-includes every source directory, and `ci/hygiene.sh` fails when one of them holds an
ignored file (`lab/.state/`, `.DS_Store` and `._*` are allowed).

## Tests

- Unit tests live next to the code (`mod tests`). `tests/rules.rs` checks every shipped rule against
  `tests/detection_corpus/`: a new rule needs a file it finds and a near miss it leaves alone.
  `tests/e2e/` runs the real binary: exit codes, signals, a real terminal, whole commands.
  `tests/live/` needs the lab.
- Test what a user or a server can cause, at the lowest level that shows it, and once. Don't test
  getters, defaults, wording or the text of source files.
- Tests that need the test hooks (`testkit`, the fake NFS server) build with the `test-support`
  feature, so `cargo test --locked --all-features` runs everything that doesn't need the lab.
- Don't wait for real time: pause tokio's clock, or wait for a condition with a deadline that only
  a hang reaches.
- Use loopback only, on ports the system picks, and no process-wide state (environment, umask,
  current directory, global log subscriber).
- Write only to a per-test `tempfile::TempDir`. Start child processes through the helpers in
  `tests/e2e/` that kill them when the test ends.
- Terminal tests skip where no pseudo terminal can be opened; `NIFFLER_REQUIRE_PTY=1` (CI) makes
  them fail instead.

## Live NFS tests

- Run them with `lab/run.sh` ([lab/README.md](lab/README.md)). It starts kernel nfsd or nfs-ganesha,
  hostile network peers and a SOCKS5 proxy in Docker, and runs every `#[ignore = "lab"]` test inside
  a Linux container that links the release's pinned, patched, static libnfs, so the live tests
  exercise the library that ships.
- Lab tests read their environment only through `src/testkit/lab.rs` (`Lab::from_env()` and
  `Lab::corpus()`), and `NFS_TEST_HOST` is always an IP address. The variables, addresses, exports and
  fixtures are in [lab/REGISTRY.md](lab/REGISTRY.md). Lab-level tests live in `tests/live/`; in-crate ones
  are allowed when they need private APIs.
- Only `#[ignore = "lab"]` is allowed (`ci/hygiene.sh` enforces it).
- `lab/run.sh -- <filter>` runs a subset, for example `lab/run.sh -- shell::` or
  `lab/run.sh -- nfs_v3::`.
- `lab/run.sh --artifact BIN` smoke-tests a static Linux release binary against the lab over
  NFSv3 and NFSv4.

## Commits

- Conventional Commits (`feat:`, `fix:`, `perf:`, `refactor:`, `docs:`, `test:`, `build:`, `ci:`,
  `style:`, `chore:`), with a body that says what changed, why, and how it was verified.
- Every commit passes the gate on its own.
- Worktrees go **outside** the repository directory; a worktree inside it breaks cargo.
- Keep comments for the non-obvious why; no narration.

## Documentation

The user documentation is the [wiki](https://github.com/dejisec/niffler/wiki), a git repository of its own. Clone it next to this one, where the
tests look for it:

```sh
git clone https://github.com/dejisec/niffler.wiki.git ../niffler.wiki
```

`NIFFLER_WIKI` names a checkout elsewhere. Without either, the tests that read the wiki pass without checking
anything, and `ci/gate.sh` prints a `SKIP` line.

| File or page | What it is for |
|---|---|
| [README.md](README.md) | what Niffler is, a first scan, links to the rest |
| `Home` | the start page of the wiki, with a list of all pages |
| `Quick-Start` | from the download to a reviewed scan |
| `Installation` | binaries, building from source, completions, man pages |
| `Privileged-Ports-and-Sudo` | source ports, the Linux capability, who owns files created under sudo |
| `Scanning` | targets, exclusions, modes, stopping a scan, recipes |
| `Terminal-Output` | the terminal dashboard, finding lines, logs and color |
| `Exit-Codes` | the exit codes and `--fail-on` |
| `NFS-Versions-and-Proxies` | `--nfs-version` and `--proxy` |
| `Database`, `Web-Dashboard`, `HTTP-API`, `Exporting` | what is stored and the ways to read it |
| `Configuration` | every setting with its key, flag, default and range; environment variables |
| `Rules` | severities, how rules run, custom rules |
| `Misconfiguration-Checks` | the export checks and their statuses |
| `Interactive-Shell` | the interactive shell |
| `How-It-Works` | discovery, connections, walker, scanner, NFSv4 relay |
| `Troubleshooting` | symptoms, causes and fixes, with links to the page that holds the fact |
| `Upgrading-from-v1` | the steps for users of 1.x; CHANGELOG.md has the full list |
| `_Sidebar`, `_Footer` | navigation; `_Sidebar` lists every page |
| [CHANGELOG.md](CHANGELOG.md) | user-visible changes per version |
| [lab/README.md](lab/README.md), [lab/REGISTRY.md](lab/REGISTRY.md) | the Docker NFS lab; its variables, addresses, exports and fixtures |

Each fact has one home. Other pages mention it briefly and link there, so a change to a default or a limit
is made in one place.

In the wiki:

- A page has no top-level heading, because GitHub shows the file name as its title. No dots in page names.
- Link to another page as `[text](Page#anchor)`, without `.md`. `_Sidebar` and `_Footer` need full URLs.
- Link to files of this repository with their `https://github.com/dejisec/niffler/blob/main/` URL.

README.md ships in the release archives with CHANGELOG.md, LICENSE and THIRD_PARTY_NOTICES.md. Its relative
links may point only to those files; everything else needs a full URL.

`tests/e2e/project.rs` checks the documentation:

- The TOML blocks of `Configuration` and `Rules` load and drive a real scan, and the custom rules find what
  they say.
- Every `niffler export` line in `Exporting` runs.
- The command table in `Interactive-Shell` equals the shell's commands.
- The exit codes in `Exit-Codes` are compared with those `tests/e2e/scan.rs` gets.
- Every link to a wiki page and its `#anchor` resolves, in the wiki and in README.md, CHANGELOG.md and this
  file. `_Sidebar` lists every page.
- The Rust version badge in README.md is right, and its relative links are exactly the files that ship with it.
- CHANGELOG.md has an entry for the version in `Cargo.toml`: under `## [Unreleased]` for a `-dev` version,
  under its own dated heading otherwise.

The tests find the TOML blocks and the shell table by the `<!-- readme-test: … -->` comments above them.
Keep those comments, and put any other TOML snippet in a `text` block.

With every user-visible change, update the page that holds the fact and the `## [Unreleased]` section of
CHANGELOG.md. When `Cargo.toml` already has the version of the next release (no `-dev`), the entry goes in
that version's section instead. After a release, `Cargo.toml` moves to the next `-dev` version.

The wiki describes the latest release and goes live with every push to it. Commit changes for an unreleased
version there locally and push them just before the release is tagged. CI's `wiki` job runs the tests above
against the published wiki. It must pass for a release and in a full manual run; on pull requests, `main` and
the weekly run it only reports.

## Third-party code

- Updating a vendored file (the fonts under `static/fonts/`, `static/js/htmx.min.js`) means updating
  its row (version and SHA-256) in THIRD_PARTY_NOTICES.md; `tests/e2e/project.rs` checks the
  hashes and that every vendored file is listed.
- New crates must use a license on the allowlist, which is the same in `deny.toml` and
  `ci/about.toml` (a test compares them). `cargo deny --all-features check` (cargo-deny 0.22.3)
  bans duplicate versions; a duplicate that can't be removed gets a `skip` with a reason.
- libnfs is pinned in `ci/libnfs.env` (`LIBNFS_VERSION`, `LIBNFS_SHA256`, `LIBNFS_PATCHLEVEL`,
  `LIBNFS_REVIEWED_HEAD`) and carries upstream fixes in `ci/patches/libnfs/`. The update policy:
  1. Review every upstream commit since `LIBNFS_REVIEWED_HEAD` that touches `lib/`, `nfs/`, `nfs4/`,
     `mount/`, `portmap/`, `include/` or `CMakeLists.txt`.
  2. Fixes for memory safety or hostile-reply handling on the client land within 7 days: either as
     `ci/patches/libnfs/NNNN-*.patch` (`git format-patch --no-signature -k` from upstream, so the
     `From` line names the upstream commit; add `-U10` where the lines around a change occur more than
     once, or `patch` may change the wrong function) with `LIBNFS_PATCHLEVEL` bumped, or as a move to a new
     release tag (new `LIBNFS_SHA256`, merged patches dropped, `LIBNFS_PATCHLEVEL=1`). Then cut a
     patch release.
  3. Anything else waits for the next minor release.
  4. Always update `LIBNFS_REVIEWED_HEAD` and the libnfs table in THIRD_PARTY_NOTICES.md, then run
     the lab (`lab/run.sh`). `tests/e2e/project.rs` fails if the
     notices and the patches disagree.

## Releasing

`.github/workflows/release.yml` publishes only from a version tag. Pull requests that touch
`build.rs`, `src/nfs/v4/`, `ci/`, `lab/run.sh`, `lab/artifact-smoke.sh` or `release.yml`, a weekly
schedule and manual runs are dry runs: they build, test, check and lab-smoke the release artifacts and
publish nothing. A change to Cargo.toml, Cargo.lock or rust-toolchain.toml does not trigger one; start it
by hand.

### Before the release

1. Check the state of the project:
   - `main` is green, and so is the latest Release dry run (the weekly one, or run it from the
     Actions tab). In the dry run's "Verify version" job, the advisory "Release environment
     requires approval" step passed; if it shows an error, fix the
     [repository settings](#repository-settings) first.
   - Review libnfs upstream with `ci/libnfs-watch.sh` (it reports a newer release and, if master has
     moved, prints a GitHub compare link from `LIBNFS_REVIEWED_HEAD`) and close or act on any open
     `upstream-libnfs` issue. Follow the update policy under
     [Third-party code](#third-party-code): backport client memory-safety and hostile-reply fixes, or note
     why a commit doesn't apply, then move `LIBNFS_REVIEWED_HEAD`.
   - Run the lab cells CI treats as informational, on Linux or Docker Desktop:
     `lab/run.sh --server kernel` (kernel nfsd, including the `shell` suite),
     then `lab/run.sh --down`.
2. Check the macOS binary by hand. Download the `niffler-aarch64-apple-darwin` artifact of the dry run
   and unpack it, then start the lab with the `host` extension:
   `LAB_HOST_NFS_PORT=2049 lab/run.sh --server ganesha --keep`. Run
   `xattr -d com.apple.quarantine niffler` if macOS asks, then
   `./niffler scan 127.0.0.1 --nfs-version 4 -d lab-v4.db`: exit 0 and at least one `BLACK` line.
   Use ganesha: on kernel nfsd the v4 pseudo-root holds the krb5-only export and the walk finds nothing
   (see [lab/README.md](lab/README.md#extensions)). Stop the
   lab with `lab/run.sh --down`.
3. Check the dashboard in a normal browser (not an automated one, whose script injection reports
   false CSP violations) with `niffler serve` on that database:
   - the token landing page and the dashboard log no CSP violation in the developer console;
   - switching the theme in one tab changes it in a second tab;
   - after a bulk action, typing in the search box still filters;
   - middle-clicking an export link downloads the export in a new tab;
   - through a real SSH tunnel to `niffler serve` on another machine (the `ssh -L 9000:127.0.0.1:8080`
     recipe in [Web dashboard](https://github.com/dejisec/niffler/wiki/Web-Dashboard#remote-access)), the
     printed URL with port 9000 opens the dashboard.

### Tagging

1. Set `version` in Cargo.toml (drop `-dev`) and run `cargo build` once (without `--locked`) so
   Cargo.lock agrees. Skip this when the version is already the one to release.
2. In CHANGELOG.md, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and add its link reference.
   If the section already has that heading, set its date to the day of the tag: a test requires a dated
   heading as soon as Cargo.toml has a version without `-dev`, so the date there may be an earlier one.
   Nothing may be left under `## [Unreleased]`, because the release notes are cut from the version's
   section only. Optionally cross-check with `git cliff --unreleased --tag vX.Y.Z --strip all`: every
   entry in its "Breaking changes" section must be covered by "Upgrading".
3. Commit `chore(release): X.Y.Z` (git-cliff skips it) and merge it to `main`.
4. Push the wiki, as described under [Documentation](#documentation): the full CI run of the release checks
   the published pages, and the README links to them. If a commit of the wiki must wait for the release, this
   is the moment to publish it.
5. `git tag -s vX.Y.Z <merge commit>`, then `git push origin vX.Y.Z`.
6. Approve the `release` environment deployment when GitHub asks. Every publish needs this approval;
   the workflow refuses to start publishing when the environment has no required reviewer.
7. Afterwards: `gh attestation verify niffler-<target>.tar.gz --repo dejisec/niffler` on a
   downloaded archive, then bump Cargo.toml and Cargo.lock to `X.Y.(Z+1)-dev` and add
   `## [Unreleased]` with at least one entry (a test refuses an empty section for the current version).

### What the workflow does

On a tag:

- `verify` (`ci/release-meta.sh`): the tag equals `v` + the Cargo.toml version, Cargo.lock agrees,
  the version is not `-dev`, CHANGELOG.md has a dated section for it, and the tagged commit is on
  `main`. Then `ci/release-env-check.sh` requires a `required_reviewers` rule on the `release`
  environment (GitHub creates an unprotected environment on first use).
- The CI workflow runs in full, with every lab job.
- `notices` generates the crate licences (cargo-about), the patched libnfs source archive (the LGPL
  source for the static library) and the release notes (`ci/release-notes.sh`, the CHANGELOG
  section).
- `build`, on each of the four targets: a static build, the tests in the release profile (without LTO) on
  that target, `ci/check-binary.sh` (linkage, macOS minimum version, the arm64 signature, and a local scan
  and export, in a container without network on Linux) and `ci/package.sh`.
- `lab-smoke` scans the lab over NFSv3 and NFSv4 with both packaged Linux binaries.
- `attest` records build provenance for the archives.
- `publish` waits for the approval, creates a draft release with the archives, the libnfs source
  and `SHA256SUMS`, downloads every asset back to verify the checksums, and only then publishes it.
  A leftover draft from a failed run is replaced; an already published release is never touched.

The release workflow has top-level `permissions: {}` and gives each job only what it needs; the CI
workflow it calls has `contents: read`. Checkouts keep no credentials, the release workflow's own jobs use
no cache (some CI jobs do), and every action is pinned to a commit SHA (Dependabot updates the pins).
macOS binaries are not notarized. `ci/release-selftest.sh` tests the release scripts against a scratch
repository and a stubbed `gh`; CI's `lint` job runs it with actionlint.

### Repository settings

These can't be set from the workflow:

- An environment `release` with a required reviewer (self-review allowed, so a sole maintainer can
  approve their own tag) and the deployment rule "tags `v*`".
- A tag ruleset that restricts creating `v*` tags to maintainers.
- Workflow permissions that allow GitHub Actions to create releases.
- A weekly `Upstream watch` workflow opens an `upstream-libnfs` issue when libnfs tags a release or
  its master moves past `LIBNFS_REVIEWED_HEAD`; issues need to be enabled.
