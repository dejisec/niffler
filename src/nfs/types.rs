use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use chrono::DateTime;

use super::error::NfsError;
pub use crate::core::NfsVersion;
pub use crate::core::display::{escape_bytes, unescape};
use crate::core::{FileStat, ServerPath};

/// v3: the server's opaque handle (at most 64 bytes); v4: the export-relative absolute path
/// bytes, `/` being the export root.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct NfsFh(Vec<u8>);

impl NfsFh {
    #[must_use]
    pub fn new(data: Vec<u8>) -> Self {
        Self(data)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl NfsVersion {
    #[must_use]
    pub const fn max_fh_len(self) -> usize {
        match self {
            Self::V3 => 64,
            Self::V4 => 4096,
        }
    }
}

/// A directory entry name as the server sent it: bytes, not necessarily UTF-8.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileName(Box<[u8]>);

impl FileName {
    #[must_use]
    pub fn new(bytes: impl Into<Box<[u8]>>) -> Self {
        Self(bytes.into())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn to_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// The reversible, display-safe form (`core::display::escape_bytes`).
    #[must_use]
    pub fn to_escaped(&self) -> Cow<'_, str> {
        escape_bytes(&self.0)
    }

    #[must_use]
    pub fn is_dot_or_dotdot(&self) -> bool {
        matches!(&*self.0, b"." | b"..")
    }
}

impl fmt::Display for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_escaped())
    }
}

impl fmt::Debug for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.to_escaped())
    }
}

impl From<&str> for FileName {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().into())
    }
}

impl From<String> for FileName {
    fn from(s: String) -> Self {
        Self(s.into_bytes().into())
    }
}

impl From<Vec<u8>> for FileName {
    fn from(b: Vec<u8>) -> Self {
        Self(b.into())
    }
}

impl From<&[u8]> for FileName {
    fn from(b: &[u8]) -> Self {
        Self(b.into())
    }
}

impl PartialEq<str> for FileName {
    fn eq(&self, other: &str) -> bool {
        *self.0 == *other.as_bytes()
    }
}

impl PartialEq<&str> for FileName {
    fn eq(&self, other: &&str) -> bool {
        *self.0 == *other.as_bytes()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum NfsFileType {
    Regular,
    Directory,
    Symlink,
    Block,
    Char,
    Fifo,
    Socket,
    #[default]
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NfsAttrs {
    pub file_type: NfsFileType,
    pub size: u64,
    /// Permission bits only (`& 0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Seconds, clamped at 0.
    pub mtime: u64,
    /// 0 = unknown.
    pub fileid: u64,
    /// `None` when the transport cannot report the filesystem id.
    pub fsid: Option<u64>,
}

pub(crate) fn clamp_mtime(raw: i64) -> u64 {
    raw.max(0).unsigned_abs()
}

impl NfsAttrs {
    /// `(fsid, fileid)` when both are known.
    #[must_use]
    pub fn identity(&self) -> Option<(u64, u64)> {
        match (self.fsid, self.fileid) {
            (Some(fsid), fileid) if fileid != 0 => Some((fsid, fileid)),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_file(&self) -> bool {
        matches!(self.file_type, NfsFileType::Regular)
    }

    #[must_use]
    pub const fn is_dir(&self) -> bool {
        matches!(self.file_type, NfsFileType::Directory)
    }

    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        matches!(self.file_type, NfsFileType::Symlink)
    }

    #[must_use]
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let ft = meta.file_type();
        let file_type = if ft.is_file() {
            NfsFileType::Regular
        } else if ft.is_dir() {
            NfsFileType::Directory
        } else if ft.is_symlink() {
            NfsFileType::Symlink
        } else if ft.is_block_device() {
            NfsFileType::Block
        } else if ft.is_char_device() {
            NfsFileType::Char
        } else if ft.is_fifo() {
            NfsFileType::Fifo
        } else if ft.is_socket() {
            NfsFileType::Socket
        } else {
            NfsFileType::Other
        };
        Self {
            file_type,
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
            mtime: clamp_mtime(meta.mtime()),
            fileid: meta.ino(),
            fsid: Some(meta.dev()),
        }
    }
}

impl From<&NfsAttrs> for FileStat {
    fn from(attrs: &NfsAttrs) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode & 0o7777,
            uid: attrs.uid,
            gid: attrs.gid,
            mtime: i64::try_from(attrs.mtime)
                .ok()
                .and_then(|secs| DateTime::from_timestamp(secs, 0)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: FileName,
    pub fh: NfsFh,
    pub attrs: NfsAttrs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirCursor {
    pub(crate) cookie: u64,
    pub(crate) verifier: [u8; 8],
}

#[derive(Debug, Clone, Default)]
pub struct DirPage {
    pub entries: Vec<DirEntry>,
    /// `None` at end of directory.
    pub next: Option<DirCursor>,
    pub skipped: u32,
}

#[derive(Debug, Clone, Default)]
pub struct DirListing {
    pub entries: Vec<DirEntry>,
    /// The entry cap was hit, or the listing ended early (then `incomplete` is set).
    pub truncated: bool,
    /// Unsafe or over-long names, and entries whose handle or attributes were unusable.
    pub skipped: u32,
    /// A later page failed; `entries` holds what was read before it.
    pub incomplete: Option<NfsError>,
}

impl From<Vec<DirEntry>> for DirListing {
    fn from(entries: Vec<DirEntry>) -> Self {
        Self {
            entries,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirLimits {
    pub max_entries: usize,
    /// For the whole listing, every page included.
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoLimits {
    pub read_max: u32,
    pub write_max: u32,
    pub dir_max: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResult {
    pub data: Vec<u8>,
    pub eof: bool,
}

/// What `create` does when the name exists: fail, or truncate the file and keep its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateMode {
    Exclusive,
    Truncate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsExport {
    /// The `escape_bytes` form of the server's export path.
    pub path: String,
    pub allowed_hosts: Vec<String>,
}

/// An export path as carried through the pipeline: escaped when it came from a server, raw
/// when the operator typed one that is not in canonical escaped form.
#[must_use]
pub fn export_server_path(path: &str) -> ServerPath {
    ServerPath::from_escaped(path).unwrap_or_else(|_| ServerPath::from_raw_str(path))
}

/// An export list entry exactly as the server sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExport {
    pub dir: Vec<u8>,
    pub groups: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpcServices {
    pub portmap: bool,
    pub nfs_versions: Vec<u8>,
    pub nfs_port: Option<u16>,
    pub mount_port: Option<u16>,
}

pub const ACCESS3_READ: u32 = 0x01;
pub const ACCESS3_LOOKUP: u32 = 0x02;
pub const ACCESS3_MODIFY: u32 = 0x04;
pub const ACCESS3_EXTEND: u32 = 0x08;
pub const ACCESS3_DELETE: u32 = 0x10;
pub const ACCESS3_EXECUTE: u32 = 0x20;

/// `None` fields are left unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetAttrs {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub mtime: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Block,
    Char,
    Fifo,
    Socket,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsStat {
    pub total_bytes: u64,
    pub free_bytes: u64,
    /// Bytes available to the calling (possibly spoofed) user.
    pub avail_bytes: u64,
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    #[test]
    fn a_file_is_identified_only_when_the_server_gives_both_ids() {
        for (fsid, fileid, want) in [
            (Some(3), 9, Some((3, 9))),
            (Some(0), 9, Some((0, 9))),
            (Some(3), 0, None),
            (None, 9, None),
        ] {
            let a = NfsAttrs {
                fsid,
                fileid,
                ..NfsAttrs::default()
            };
            assert_eq!(a.identity(), want, "{fsid:?} {fileid}");
        }
    }

    #[test]
    fn odd_modes_and_times_become_valid_file_facts() {
        for (mtime, want) in [
            (1_700_000_000, DateTime::from_timestamp(1_700_000_000, 0)),
            (i64::MAX as u64, None),
            (u64::MAX, None),
        ] {
            let stat = FileStat::from(&NfsAttrs {
                mode: 0o104_755,
                mtime,
                ..NfsAttrs::default()
            });
            assert_eq!((stat.mode, stat.mtime), (0o4755, want), "{mtime}");
        }
        assert_eq!([-1, i64::MIN, 42].map(clamp_mtime), [0, 0, 42]);
    }

    #[test]
    fn local_files_get_the_same_attributes_as_nfs_ones() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("file"), b"hello").unwrap();
        std::fs::set_permissions(at("file"), std::fs::Permissions::from_mode(0o4640)).unwrap();
        std::os::unix::fs::symlink("file", at("link")).unwrap();
        let fifo = CString::new(at("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let attrs = |path: &std::path::Path| {
            NfsAttrs::from_metadata(&std::fs::symlink_metadata(path).unwrap())
        };
        for (path, want) in [
            (at("file"), NfsFileType::Regular),
            (at(""), NfsFileType::Directory),
            (at("link"), NfsFileType::Symlink),
            (at("fifo"), NfsFileType::Fifo),
            ("/dev/null".into(), NfsFileType::Char),
        ] {
            assert_eq!(attrs(&path).file_type, want, "{}", path.display());
        }
        let meta = std::fs::metadata(at("file")).unwrap();
        let a = attrs(&at("file"));
        assert_eq!((a.size, a.mode), (5, 0o4640));
        assert_eq!(a.identity(), Some((meta.dev(), meta.ino())));
    }
}
