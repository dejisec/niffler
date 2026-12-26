# Third-party notices

Niffler is released under the MIT license (see LICENSE). It includes the components below.

## Web dashboard assets

These files are compiled into every Niffler binary and served by `niffler serve`.

| File | Component | Version | License | Upstream | SHA-256 |
|---|---|---|---|---|---|
| `static/fonts/dm-sans-400.woff2` | DM Sans | Google Fonts latin subset | OFL-1.1 | https://github.com/googlefonts/dm-fonts | `4ab51eb2cd7305d177187908d6397474d4520663f6c6e572feb0a64f4fa80006` |
| `static/fonts/dm-sans-500.woff2` | DM Sans | Google Fonts latin subset | OFL-1.1 | https://github.com/googlefonts/dm-fonts | `19bf1984956517c35c2bd35b6cdedac12a21d6fcd3596c614ecdfb88b648909d` |
| `static/fonts/dm-sans-600.woff2` | DM Sans | Google Fonts latin subset | OFL-1.1 | https://github.com/googlefonts/dm-fonts | `6bb2b2645ba5eeaecf56322c543fa3a75b87b927977b9c03b1dabc4205089120` |
| `static/fonts/jetbrains-mono-400.woff2` | JetBrains Mono | Google Fonts latin subset | OFL-1.1 | https://github.com/JetBrains/JetBrainsMono | `14425ba9c695763c1547f48a206b7aa60350a33ae23de09f0407877f3fcd89eb` |
| `static/fonts/jetbrains-mono-500.woff2` | JetBrains Mono | Google Fonts latin subset | OFL-1.1 | https://github.com/JetBrains/JetBrainsMono | `cb182feeed4d798ff6961d3c79f7026279448fca0676438aaecb21f3fc39553a` |
| `static/js/htmx.min.js` | htmx | 2.0.11 | 0BSD | https://github.com/bigskysoftware/htmx | `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717` |

DM Sans: Copyright 2014 The DM Sans Project Authors (https://github.com/googlefonts/dm-fonts).
JetBrains Mono: Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono).
Both are licensed under the SIL Open Font License, Version 1.1; the full text is in
`static/fonts/OFL.txt` (served at `/static/fonts/OFL.txt`), and in `licenses/fonts-OFL-1.1.txt` in
release archives.

htmx is licensed under the Zero-Clause BSD license (verbatim from the htmx 2.0.11 `LICENSE`):

```text
Zero-Clause BSD
=============

Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED “AS IS” AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE
FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

## Libraries statically linked into release binaries

### libnfs 8.1.0 (niffler.2)

libnfs 8.1.0 (https://github.com/sahlberg/libnfs, tag `libnfs-8.1.0`, tarball SHA-256 in
`ci/libnfs.env`) with these upstream commits applied, in this order, from `ci/patches/libnfs/`:

| Patch | Upstream commit | Subject |
|---|---|---|
| 0001 | `3cbf51bd` | nfs4: return after failing fcntl when the GETATTR reply does not parse |
| 0002 | `66cc3b8c` | nfs3: reject a GETACL reply whose ACE counts exceed its arrays |
| 0003 | `86398529` | nfs4: only follow an OPEN NFS4ERR_SYMLINK for requests that sent OPEN |
| 0004 | `6b50f846` | nfs4: resolve a path that normalizes to "" to "/" |
| 0005 | `e6ed2b1d` | nfs4: fail a path walk whose first LOOKUP returns NFS4ERR_SYMLINK |
| 0006 | `2fedf883` | nfs4: do not load the FSID attribute through a misaligned uint64_t |
| 0007 | `3fb4f2a2` | nfs3, nfs4: reject an empty filehandle from the server |
| 0008 | `bbfe9371` | nfs3, nfs4: follow an absolute symlink from the export's root |
| 0009 | `d3e1aa98` | nfs3, nfs4: trim the comments around absolute symlink handling |
| 0010 | `5638719f` | nfs3, nfs4: normalize an absolute symlink target before the export check |
| 0011 | `7306d5f9` | cmake: do not write absolute library paths into libnfs.pc |
| 0012 | `03882db5` | nfs4: send the anonymous stateid in chmod, chown and utimes by path |

The library is licensed under the GNU Lesser General Public License, version 2.1 or (at your option)
any later version; its protocol definition files are under the simplified BSD license. Release
archives contain `licenses/libnfs-COPYING`, `licenses/libnfs-LICENCE-LGPL-2.1.txt` and
`licenses/libnfs-LICENCE-BSD.txt`.

The exact source compiled into a release, with the patches applied and included, is attached to that
GitHub release as `libnfs-8.1.0-niffler.2-source.tar.gz` and listed in its `SHA256SUMS`.
`ci/libnfs.sh source OUTDIR` produces the same archive from this repository.

To use a modified libnfs, install it as a static library into a prefix of its own and build Niffler
from source against it:

    cmake -S libnfs -B build -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_INSTALL_PREFIX=/opt/my-libnfs
    cmake --build build && cmake --install build
    PKG_CONFIG_LIBDIR=/opt/my-libnfs/lib/pkgconfig LIBNFS_STATIC=1 cargo build --release --locked

Niffler links the libnfs that this pkg-config file describes; a prefix that also holds a shared
libnfs links it dynamically. `ci/libnfs.sh build PREFIX` is the build the releases use.

### SQLite

Compiled from the amalgamation bundled with the `libsqlite3-sys` crate. SQLite is in the public domain.

### musl libc 1.2.5 (Linux builds)

The C library linked by the Rust toolchain's `*-linux-musl` targets. Copyright © 2005-2020 Rich
Felker, et al. MIT license; the full notice is in `ci/licenses/musl-COPYRIGHT.txt`, and in
`licenses/musl-COPYRIGHT.txt` in release archives.

### Rust runtime

The Rust standard library (MIT OR Apache-2.0); compiler-builtins, which includes parts of LLVM
compiler-rt (Apache-2.0 WITH LLVM-exception); and, in Linux builds, LLVM libunwind (Apache-2.0 WITH
LLVM-exception).

## Rust crates

The licenses of all Rust crates compiled into a release are listed in `licenses/rust-crates.html` in the
release archive, generated with cargo-about from `ci/about.toml`:

    cargo about generate --locked --fail -c ci/about.toml -o rust-crates.html ci/about.hbs
