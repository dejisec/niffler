use std::fs::{File, FileType, OpenOptions};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use niffler::core::fs::{CheckError, CreateMode, OwnerPolicy, clear_nonblock, create_private};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    Truncate,
    Append,
}

impl From<WriteMode> for CreateMode {
    fn from(mode: WriteMode) -> Self {
        match mode {
            WriteMode::Truncate => Self::Truncate,
            WriteMode::Append => Self::Append,
        }
    }
}

/// Opens a file that will hold findings or logs. An existing character device or FIFO
/// (`/dev/stdout`, `/dev/null`, a pipe) is opened as it is, but only if it, and the path when
/// that is a symlink, belongs to this user (or the sudo user) or root, and a FIFO must already
/// have a reader. Anything else goes through `create_private`: 0600, no symlinks, no foreign
/// owner. A refusal is `PermissionDenied`.
pub fn open_private(path: &Path, mode: WriteMode) -> io::Result<File> {
    open_with(path, mode, OwnerPolicy::current())
}

fn open_with(path: &Path, mode: WriteMode, policy: OwnerPolicy) -> io::Result<File> {
    if std::fs::metadata(path).is_ok_and(|m| is_stream(m.file_type())) {
        return open_stream(path, mode, policy);
    }
    create_private(path, mode.into(), policy).map_err(|e| match e {
        CheckError::Io(e) => e,
        CheckError::Insecure(why) => io::Error::new(io::ErrorKind::PermissionDenied, why),
    })
}

fn open_stream(path: &Path, mode: WriteMode, policy: OwnerPolicy) -> io::Result<File> {
    let refuse = |why: String| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {}: {why}", path.display()),
        )
    };
    let link = std::fs::symlink_metadata(path)?;
    if link.file_type().is_symlink() && !policy.accepts(link.uid()) {
        return Err(refuse(format!(
            "it is a symbolic link owned by uid {}, not by this user or root",
            link.uid()
        )));
    }
    let mut opts = OpenOptions::new();
    // O_NONBLOCK: opening a FIFO nobody reads fails with ENXIO instead of hanging.
    opts.custom_flags(libc::O_NONBLOCK);
    match mode {
        WriteMode::Truncate => opts.write(true),
        WriteMode::Append => opts.append(true),
    };
    let file = opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENXIO) {
            io::Error::new(
                e.kind(),
                format!("{}: no process is reading the FIFO", path.display()),
            )
        } else {
            e
        }
    })?;
    let meta = file.metadata()?;
    if !is_stream(meta.file_type()) {
        return Err(refuse("it was replaced while being opened".to_owned()));
    }
    if !policy.accepts(meta.uid()) {
        return Err(refuse(format!(
            "it is owned by uid {}, not by this user or root",
            meta.uid()
        )));
    }
    clear_nonblock(&file)?;
    Ok(file)
}

fn is_stream(kind: FileType) -> bool {
    kind.is_char_device() || kind.is_fifo()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, lchown, symlink};
    use std::path::PathBuf;

    use super::*;

    const MODES: [WriteMode; 2] = [WriteMode::Truncate, WriteMode::Append];

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn fifo_in(dir: &tempfile::TempDir) -> PathBuf {
        let path = dir.path().join("fifo");
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        path
    }

    fn reader(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .unwrap()
    }

    /// A policy that rejects `path`'s owner, taking it away from root first if needed.
    fn foreign_to(path: &Path) -> OwnerPolicy {
        let mut owner = std::fs::symlink_metadata(path).unwrap().uid();
        if owner == 0 {
            owner = 4242;
            lchown(path, Some(owner), None).unwrap();
        }
        OwnerPolicy {
            euid: owner + 1,
            sudo: None,
        }
    }

    #[test]
    fn a_regular_file_becomes_private_and_a_link_to_one_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let (file, link) = (dir.path().join("out"), dir.path().join("link"));
        symlink(&file, &link).unwrap();
        for (mode, want) in [(WriteMode::Append, "oldnew"), (WriteMode::Truncate, "new")] {
            std::fs::write(&file, "old").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = open_private(&link, mode).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{mode:?}");
            assert_eq!(mode_of(&file), 0o644, "{mode:?}");
            open_private(&file, mode)
                .unwrap()
                .write_all(b"new")
                .unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), want, "{mode:?}");
            assert_eq!(mode_of(&file), 0o600, "{mode:?}");
        }
    }

    #[test]
    fn a_fifo_with_a_reader_and_a_device_are_used_as_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = fifo_in(&dir);
        let mut reader = reader(&fifo);
        for mode in MODES {
            let mut file = open_private(&fifo, mode).unwrap();
            // SAFETY: the fd is open and owned by `file`.
            let flags =
                unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&file), libc::F_GETFL) };
            assert_eq!(flags & libc::O_NONBLOCK, 0, "{mode:?} must block");
            file.write_all(b"hi").unwrap();
        }
        let mut got = String::new();
        reader.read_to_string(&mut got).unwrap();
        assert_eq!(got, "hihi");
        assert_eq!(mode_of(&fifo), 0o644);

        let null = Path::new("/dev/null");
        let before = mode_of(null);
        for mode in MODES {
            open_private(null, mode).unwrap().write_all(b"x").unwrap();
        }
        assert_eq!(mode_of(null), before);
    }

    #[test]
    fn a_fifo_without_a_reader_fails_instead_of_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = fifo_in(&dir);
        for mode in MODES {
            assert_eq!(
                open_private(&fifo, mode).unwrap_err().to_string(),
                format!("{}: no process is reading the FIFO", fifo.display())
            );
        }
    }

    #[test]
    fn a_stream_or_a_link_to_one_owned_by_someone_else_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = fifo_in(&dir);
        let _reader = reader(&fifo);
        let (to_fifo, to_null) = (dir.path().join("a"), dir.path().join("b"));
        symlink(&fifo, &to_fifo).unwrap();
        symlink("/dev/null", &to_null).unwrap();
        let policy = foreign_to(&fifo);
        for path in [&fifo, &to_fifo, &to_null] {
            let policy = if *path == to_null {
                foreign_to(path)
            } else {
                policy
            };
            for mode in MODES {
                let err = open_with(path, mode, policy).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
                let (what, why) = (format!("refusing {}: ", path.display()), "owned by uid");
                let text = err.to_string();
                assert!(text.starts_with(&what) && text.contains(why), "{text}");
            }
        }
        // Root's device itself is accepted by any policy: only the link was the problem.
        open_with(Path::new("/dev/null"), WriteMode::Truncate, policy).unwrap();
    }
}
