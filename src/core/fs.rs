//! Files that hold secrets: created 0600, never through a symlink, never owned by a stranger.

use std::ffi::CString;
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

const PRIVATE_MODE: u32 = 0o600;

/// Who may own a file we store secrets in: our euid, root, and (only when euid is 0) the
/// `SUDO_UID`/`SUDO_GID` user, who becomes the owner of files we create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerPolicy {
    pub euid: u32,
    pub sudo: Option<(u32, u32)>,
}

impl OwnerPolicy {
    #[must_use]
    pub fn current() -> Self {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let uid = std::env::var("SUDO_UID").ok();
        let gid = std::env::var("SUDO_GID").ok();
        Self::from_parts(euid, uid.as_deref(), gid.as_deref())
    }

    fn from_parts(euid: u32, sudo_uid: Option<&str>, sudo_gid: Option<&str>) -> Self {
        let sudo = if euid == 0 {
            sudo_uid
                .and_then(|u| u.parse().ok())
                .zip(sudo_gid.and_then(|g| g.parse().ok()))
        } else {
            None
        };
        Self { euid, sudo }
    }

    #[must_use]
    pub fn accepts(&self, uid: u32) -> bool {
        uid == self.euid || uid == 0 || self.sudo.is_some_and(|(sudo_uid, _)| sudo_uid == uid)
    }

    #[must_use]
    pub const fn chown_to(&self) -> Option<(u32, u32)> {
        if self.euid == 0 { self.sudo } else { None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateMode {
    New,
    Truncate,
    Append,
}

#[derive(Debug, thiserror::Error)]
#[error("refusing {}: {reason}", path.display())]
pub struct Insecure {
    pub path: PathBuf,
    pub reason: String,
}

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Insecure(#[from] Insecure),
}

fn insecure(path: &Path, why: impl std::fmt::Display) -> CheckError {
    CheckError::Insecure(Insecure {
        path: path.to_owned(),
        reason: why.to_string(),
    })
}

/// `access(2)` for the effective user. It opens no descriptor, so unlike a trial open it cannot
/// drop the POSIX locks this process holds on the file.
pub fn access(path: &Path, mode: libc::c_int) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: path is a NUL-terminated string that outlives the call.
    let rc = unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), mode, libc::AT_EACCESS) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn verify(path: &Path, meta: &Metadata, policy: OwnerPolicy) -> Result<(), CheckError> {
    let kind = meta.file_type();
    if kind.is_symlink() {
        return Err(insecure(path, "it is a symbolic link"));
    }
    if !kind.is_file() {
        return Err(insecure(path, "it is not a regular file"));
    }
    if meta.nlink() > 1 {
        return Err(insecure(path, "it has other hard links"));
    }
    if !policy.accepts(meta.uid()) {
        return Err(insecure(
            path,
            format_args!(
                "it is owned by uid {}, not by this user or root",
                meta.uid()
            ),
        ));
    }
    Ok(())
}

/// lstat-based check of an existing path: `Ok(None)` if absent; `Err` if it is a symlink, not a
/// regular file, hard-linked elsewhere, or owned by a uid the policy does not accept.
pub fn check_existing(path: &Path, policy: OwnerPolicy) -> Result<Option<Metadata>, CheckError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    verify(path, &meta, policy)?;
    Ok(Some(meta))
}

/// Opens with `O_NOFOLLOW | O_CLOEXEC` and mode 0600. A new file is fchown'd to
/// `policy.chown_to()`. An existing file must pass the owner check and is fchmod'ed to 0600
/// through the fd. `CreateMode::New` is `O_CREAT | O_EXCL`: any existing path, a symlink
/// included, fails with `CheckError::Io` of kind `AlreadyExists` before any owner check.
pub fn create_private(
    path: &Path,
    mode: CreateMode,
    policy: OwnerPolicy,
) -> Result<File, CheckError> {
    if mode == CreateMode::New {
        return create_new(path, policy);
    }
    let Some(before) = check_existing(path, policy)? else {
        return create_new(path, policy);
    };
    let mut opts = OpenOptions::new();
    // O_NONBLOCK: a FIFO swapped in after the lstat must not block the open.
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if mode == CreateMode::Append {
        opts.append(true);
    } else {
        opts.write(true);
    }
    let file = opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            insecure(path, "it is a symbolic link")
        } else {
            e.into()
        }
    })?;
    let meta = file.metadata()?;
    if (meta.dev(), meta.ino()) != (before.dev(), before.ino()) {
        return Err(insecure(path, "it was replaced while being opened"));
    }
    verify(path, &meta, policy)?;
    clear_nonblock(&file)?;
    if meta.mode() & 0o7777 != PRIVATE_MODE {
        file.set_permissions(Permissions::from_mode(PRIVATE_MODE))?;
    }
    if mode == CreateMode::Truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

pub fn clear_nonblock(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: fd is an open descriptor owned by `file` for the duration of both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above; F_SETFL only changes the file status flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_new(path: &Path, policy: OwnerPolicy) -> Result<File, CheckError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_MODE)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if let Some((uid, gid)) = policy.chown_to() {
        fchown(&file, Some(uid), Some(gid))?;
    }
    // The umask may have removed bits from the create mode.
    file.set_permissions(Permissions::from_mode(PRIVATE_MODE))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use super::*;

    const REUSE: [CreateMode; 2] = [CreateMode::Truncate, CreateMode::Append];
    const ALL: [CreateMode; 3] = [CreateMode::New, CreateMode::Truncate, CreateMode::Append];

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn write_file(path: &Path, bytes: &[u8], mode: u32) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    /// The umask belongs to the whole process, so this test runs itself again under others.
    #[test]
    fn a_created_file_is_0600_under_any_umask() {
        const DIR: &str = "NIFFLER_UMASK_TEST_DIR";
        if let Some(dir) = std::env::var_os(DIR) {
            for mode in ALL {
                let path = Path::new(&dir).join(format!("{mode:?}"));
                let mut f = create_private(&path, mode, OwnerPolicy::current()).unwrap();
                f.write_all(b"x").unwrap();
            }
            return;
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        for umask in ["000", "022", "777"] {
            let dir = tempfile::tempdir().unwrap();
            let out = Command::new("sh")
                .args(["-c", r#"umask "$0" && exec "$@""#, umask])
                .arg(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg(format!("{module}::a_created_file_is_0600_under_any_umask"))
                .env(DIR, dir.path())
                // A coverage profile created under these umasks could not be read back.
                .env("LLVM_PROFILE_FILE", "/dev/null")
                .output()
                .unwrap();
            assert!(out.status.success(), "umask {umask}: {out:?}");
            for mode in ALL {
                let path = dir.path().join(format!("{mode:?}"));
                assert_eq!(mode_of(&path), 0o600, "umask {umask} {mode:?}");
            }
        }
    }

    #[test]
    fn a_new_file_is_private_before_anything_else_happens_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let sudo = OwnerPolicy {
            euid: 0,
            sudo: Some((4242, 4242)),
        };
        // Without root the chown fails and leaves the file exactly as it was created.
        let made = create_private(&path, CreateMode::New, sudo);
        assert_eq!(made.is_ok(), crate::sys::is_root(), "{made:?}");
        assert_eq!(mode_of(&path) & !PRIVATE_MODE, 0);
    }

    #[test]
    fn an_existing_file_is_tightened_and_truncated_or_appended_to() {
        let dir = tempfile::tempdir().unwrap();
        for (mode, want) in [
            (CreateMode::Truncate, "new"),
            (CreateMode::Append, "oldnew"),
        ] {
            for bits in [0o666, 0o600, 0o4700] {
                let path = dir.path().join("f");
                write_file(&path, b"old", bits);
                let mut f = create_private(&path, mode, OwnerPolicy::current()).unwrap();
                f.write_all(b"new").unwrap();
                assert_eq!(mode_of(&path), 0o600, "{mode:?} {bits:o}");
                assert_eq!(std::fs::read_to_string(&path).unwrap(), want, "{mode:?}");
                // SAFETY: f owns the open descriptor.
                let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
                assert_eq!(flags & libc::O_NONBLOCK, 0, "{mode:?} must block");
            }
        }
    }

    #[test]
    fn creating_a_new_file_refuses_every_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let (file, link, dangling) = (
            dir.path().join("file"),
            dir.path().join("link"),
            dir.path().join("dangling"),
        );
        write_file(&file, b"keep", 0o644);
        symlink(&file, &link).unwrap();
        symlink(dir.path().join("gone"), &dangling).unwrap();
        for path in [&file, &link, &dangling] {
            let err = create_private(path, CreateMode::New, OwnerPolicy::current()).unwrap_err();
            assert!(
                matches!(&err, CheckError::Io(e) if e.kind() == io::ErrorKind::AlreadyExists),
                "{}: {err}",
                path.display()
            );
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
        assert_eq!(mode_of(&file), 0o644);
        assert!(!dir.path().join("gone").exists());
    }

    #[test]
    fn a_path_that_is_not_our_own_plain_file_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        write_file(&at("target"), b"keep", 0o644);
        symlink(at("target"), at("link")).unwrap();
        symlink(at("gone"), at("dangling")).unwrap();
        write_file(&at("shared"), b"keep", 0o644);
        std::fs::hard_link(at("shared"), at("hard")).unwrap();
        std::fs::create_dir(at("dir")).unwrap();
        let fifo = CString::new(at("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        for (name, why) in [
            ("link", "it is a symbolic link"),
            ("dangling", "it is a symbolic link"),
            ("hard", "it has other hard links"),
            ("dir", "it is not a regular file"),
            ("fifo", "it is not a regular file"),
        ] {
            let path = at(name);
            let want = format!("refusing {}: {why}", path.display());
            let policy = OwnerPolicy::current();
            for mode in REUSE {
                let err = create_private(&path, mode, policy).unwrap_err();
                assert_eq!(err.to_string(), want, "{mode:?}");
            }
            assert_eq!(check_existing(&path, policy).unwrap_err().to_string(), want);
        }
        for name in ["target", "shared"] {
            assert_eq!(std::fs::read(at(name)).unwrap(), b"keep", "{name}");
            assert_eq!(mode_of(&at(name)), 0o644, "{name}");
        }
        assert!(!at("gone").exists());
    }

    #[test]
    fn a_file_owned_by_someone_else_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        write_file(&path, b"theirs", 0o644);
        let mut owner = std::fs::metadata(&path).unwrap().uid();
        if owner == 0 {
            owner = 4242;
            std::os::unix::fs::chown(&path, Some(owner), None).unwrap();
        }
        let stranger = OwnerPolicy {
            euid: owner + 1,
            sudo: None,
        };
        for mode in REUSE {
            assert_eq!(
                create_private(&path, mode, stranger)
                    .unwrap_err()
                    .to_string(),
                format!(
                    "refusing {}: it is owned by uid {owner}, not by this user or root",
                    path.display()
                )
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"theirs");
        assert_eq!(mode_of(&path), 0o644);
    }

    #[test]
    fn access_is_what_the_mode_allows_the_effective_user() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_file(&path, b"x", 0o400);
        assert!(access(&path, libc::R_OK).is_ok());
        let code = |r: io::Result<()>| r.unwrap_err().raw_os_error();
        if !crate::sys::is_root() {
            assert_eq!(code(access(&path, libc::W_OK)), Some(libc::EACCES));
        }
        let gone = dir.path().join("gone");
        assert_eq!(code(access(&gone, libc::R_OK)), Some(libc::ENOENT));
        let err = access(Path::new("a\0b"), libc::R_OK).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn the_sudo_user_counts_only_for_root() {
        for (euid, uid, gid, sudo) in [
            (0, Some("1001"), Some("1002"), Some((1001, 1002))),
            (1000, Some("1001"), Some("1002"), None),
            (0, Some("x"), Some("1002"), None),
            (0, Some("1001"), None, None),
        ] {
            let p = OwnerPolicy::from_parts(euid, uid, gid);
            let case = format!("euid {euid} SUDO_UID={uid:?} SUDO_GID={gid:?}");
            assert_eq!(p.chown_to(), sudo, "{case}");
            assert_eq!(p.accepts(1001), sudo.is_some(), "{case}");
            assert!(
                p.accepts(euid) && p.accepts(0) && !p.accepts(1002),
                "{case}"
            );
        }
    }
}
