use std::path::{Path, PathBuf};

const SHIM_C: &str = "src/nfs/v4/shim.c";
const SHIM_H: &str = "src/nfs/v4/shim.h";
const HEADERS: &[&str] = &["libnfs.h", "libnfs-raw.h", "libnfs-zdr.h"];
// A wrong pread/pwrite argument order or a missing prototype must not compile.
const STRICT_FLAGS: &[&str] = &[
    "-Werror=implicit-function-declaration",
    "-Werror=int-conversion",
    "-Werror=incompatible-pointer-types",
    "-Werror=incompatible-function-pointer-types",
];
// New in 8.0. The version in libnfs.pc is the shared library's, not the release's.
const NEW_IN_8: &str = "nfs_fallocate_async";

fn fail(msg: &str) -> ! {
    println!("cargo::error={msg}");
    std::process::exit(1)
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=rules");
    emit_git_sha();
    if std::env::var_os("CARGO_FEATURE_NFS4").is_none() {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() != Ok("unix") {
        fail("the nfs4 feature needs a Unix target with libnfs; build with --no-default-features");
    }
    build_shim();
}

fn build_shim() {
    for var in [
        "PKG_CONFIG_PATH",
        "PKG_CONFIG_LIBDIR",
        "PKG_CONFIG_SYSROOT_DIR",
    ] {
        println!("cargo::rerun-if-env-changed={var}");
    }
    let lib = pkg_config::Config::new()
        .cargo_metadata(false)
        .probe("libnfs")
        .unwrap_or_else(|e| {
            fail(&format!(
                "libnfs not found via pkg-config ({}); install libnfs >= 8.0 development files \
                 or build with --no-default-features",
                one_line(&e.to_string())
            ))
        });
    println!("cargo::rerun-if-changed={SHIM_C}");
    println!("cargo::rerun-if-changed={SHIM_H}");
    for dir in &lib.include_paths {
        for h in HEADERS {
            let path = dir.join("nfsc").join(h);
            if path.exists() {
                println!("cargo::rerun-if-changed={}", path.display());
            }
        }
    }

    if !probe(&lib.include_paths, NEW_IN_8) {
        fail(
            "libnfs >= 8.0 is required: older releases can read past the end of a malicious \
             server's reply; install a newer libnfs or build with --no-default-features",
        );
    }

    let mut b = cc::Build::new();
    b.file(SHIM_C).includes(&lib.include_paths).warnings(true);
    for f in STRICT_FLAGS {
        b.flag_if_supported(f);
    }
    b.try_compile("niffler_nfs_shim").unwrap_or_else(|e| {
        fail(&format!(
            "cannot compile the libnfs shim against {:?}: {}; libnfs >= 8.0 is required",
            lib.include_paths,
            one_line(&e.to_string())
        ))
    });
    for p in &lib.link_paths {
        println!("cargo::rustc-link-search=native={}", p.display());
    }
    for l in &lib.libs {
        println!("cargo::rustc-link-lib={l}");
    }
}

/// Whether the installed header declares `sym`.
fn probe(includes: &[PathBuf], sym: &str) -> bool {
    let Some(out) = std::env::var_os("OUT_DIR") else {
        fail("OUT_DIR is not set");
    };
    let dir = Path::new(&out).join("probe");
    let src = dir.join(format!("{sym}.c"));
    let written = std::fs::create_dir_all(&dir).and_then(|()| {
        std::fs::write(
            &src,
            format!("#include <nfsc/libnfs.h>\nvoid *p(void) {{ return (void *)&{sym}; }}\n"),
        )
    });
    if let Err(e) = written {
        fail(&format!("cannot write {}: {e}", src.display()));
    }
    cc::Build::new()
        .file(&src)
        .includes(includes)
        .out_dir(&dir)
        .cargo_metadata(false)
        .cargo_warnings(false)
        .warnings(false)
        .try_compile_intermediates()
        .is_ok()
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn emit_git_sha() {
    println!("cargo::rerun-if-env-changed=NIFFLER_GIT_SHA");
    let sha = std::env::var("NIFFLER_GIT_SHA")
        .ok()
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_graphic()))
        .or_else(git_sha)
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo::rustc-env=NIFFLER_GIT_SHA={sha}");
}

fn git_sha() -> Option<String> {
    // A source tarball unpacked inside some other repository must not take its SHA.
    let top = git(&["rev-parse", "--show-toplevel"])?;
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")?;
    if std::fs::canonicalize(top).ok()? != std::fs::canonicalize(manifest).ok()? {
        return None;
    }
    // logs/HEAD changes on every commit, also in a worktree whose HEAD names a branch.
    if let Some(dir) = git(&["rev-parse", "--absolute-git-dir"]) {
        for file in ["HEAD", "logs/HEAD"] {
            let path = Path::new(&dir).join(file);
            if path.exists() {
                println!("cargo::rerun-if-changed={}", path.display());
            }
        }
    }
    let sha = git(&["rev-parse", "HEAD"])?;
    (sha.len() >= 12 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then(|| sha[..12].to_owned())
}

fn git(args: &[&str]) -> Option<String> {
    let dir = std::env::var_os("CARGO_MANIFEST_DIR")?;
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()
        .map(|s| s.trim().to_owned())
}
