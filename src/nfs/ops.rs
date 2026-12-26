use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;

use super::auth::AuthCreds;
use super::error::{NfsError, NfsResult};
use super::types::{
    CreateMode, DirCursor, DirLimits, DirListing, DirPage, FileName, FsStat, IoLimits, NfsAttrs,
    NfsFh, NfsVersion, NodeKind, ReadResult, SetAttrs,
};

/// Resolves once every resource of a consumed connection is released.
pub type Closer = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Longest name component NFS servers accept.
pub(crate) const MAX_NAME_LEN: usize = 255;

/// One mounted export with fixed AUTH_SYS credentials. Names are bytes; `.` and `..` are
/// accepted only by `lookup`. Every async method takes `&mut self`: one call in flight per
/// connection.
#[async_trait::async_trait]
pub trait NfsOps: Send {
    fn version(&self) -> NfsVersion;
    fn root_handle(&self) -> &NfsFh;
    fn root_attrs(&self) -> Option<NfsAttrs>;
    fn is_usable(&self) -> bool;
    fn dir_limits(&self) -> DirLimits;
    fn io_limits(&self) -> IoLimits;
    /// Whether this connection's source port is reserved; `None` when unknown or proxied.
    fn source_privileged(&self) -> Option<bool>;
    /// Changes the identity for later calls on this connection without a new mount.
    fn set_auth(&mut self, creds: &AuthCreds) -> NfsResult<()>;
    fn into_closer(self: Box<Self>) -> Closer
    where
        Self: 'static,
    {
        Box::pin(async move { drop(self) })
    }

    async fn ping(&mut self) -> NfsResult<()>;
    /// One server-sized page; `next == None` is the end of the directory. `.` and `..` are
    /// dropped; unsafe names and unusable entries are counted in `skipped`.
    async fn readdir_page(&mut self, dir: &NfsFh, cursor: Option<DirCursor>) -> NfsResult<DirPage>;
    async fn read_dir(&mut self, dir: &NfsFh) -> NfsResult<DirListing> {
        let limits = self.dir_limits();
        dir::collect(self, dir, limits).await
    }
    async fn getattr(&mut self, fh: &NfsFh) -> NfsResult<NfsAttrs>;
    async fn lookup(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<(NfsFh, NfsAttrs)>;
    /// The subset of `mask` (`ACCESS3_*`) the server grants.
    async fn access(&mut self, fh: &NfsFh, mask: u32) -> NfsResult<u32>;
    /// At most `count` (clamped to `io_limits().read_max`) bytes. A short read is not EOF;
    /// callers loop until `eof`.
    async fn read(&mut self, fh: &NfsFh, offset: u64, count: u32) -> NfsResult<ReadResult>;
    async fn readlink(&mut self, link: &NfsFh) -> NfsResult<Vec<u8>>;
    /// A durable write of a prefix of `data`; returns how many bytes were written.
    async fn write(&mut self, fh: &NfsFh, offset: u64, data: &[u8]) -> NfsResult<u32>;
    async fn create(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        mode: u32,
        how: CreateMode,
    ) -> NfsResult<(NfsFh, NfsAttrs)>;
    async fn mkdir(&mut self, dir: &NfsFh, name: &[u8], mode: u32) -> NfsResult<(NfsFh, NfsAttrs)>;
    async fn remove(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()>;
    async fn rmdir(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()>;
    async fn setattr(&mut self, fh: &NfsFh, attrs: SetAttrs) -> NfsResult<()>;
    async fn fsstat(&mut self, fh: &NfsFh) -> NfsResult<FsStat>;
    async fn rename(
        &mut self,
        from_dir: &NfsFh,
        from: &[u8],
        to_dir: &NfsFh,
        to: &[u8],
    ) -> NfsResult<()>;
    async fn link(&mut self, target: &NfsFh, dir: &NfsFh, name: &[u8]) -> NfsResult<()>;
    async fn symlink(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        target: &[u8],
        mode: u32,
    ) -> NfsResult<(NfsFh, NfsAttrs)>;
    /// `spec` is (major, minor) for device nodes.
    async fn mknod(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        kind: NodeKind,
        mode: u32,
        spec: Option<(u32, u32)>,
    ) -> NfsResult<(NfsFh, NfsAttrs)>;
}

pub(crate) mod dir {
    use super::{
        DirCursor, DirLimits, DirListing, FileName, HashSet, NfsError, NfsFh, NfsOps, NfsResult,
    };

    /// Reads every page of `dir` under one deadline (`limits.timeout`), keeping at most
    /// `limits.max_entries` raw entries. A failure on the first page is `Err`; a later one
    /// keeps what was read and sets `incomplete`.
    pub(crate) async fn collect<O: NfsOps + ?Sized>(
        ops: &mut O,
        dir: &NfsFh,
        limits: DirLimits,
    ) -> NfsResult<DirListing> {
        let deadline = tokio::time::Instant::now() + limits.timeout;
        let mut listing = DirListing::default();
        let mut cursor: Option<DirCursor> = None;
        let mut cookies = HashSet::new();
        let mut empty_pages = 0u32;
        let mut raw = 0usize;
        let mut any_page = false;
        let mut seen: Option<HashSet<FileName>> = None;

        let stop = |mut listing: DirListing, err: NfsError| {
            listing.truncated = true;
            listing.incomplete = Some(err);
            listing
        };

        loop {
            let page = tokio::time::timeout_at(deadline, ops.readdir_page(dir, cursor))
                .await
                .unwrap_or(Err(NfsError::Timeout {
                    op: "directory listing",
                    after: limits.timeout,
                }));
            let page = match page {
                Ok(page) => page,
                Err(NfsError::BadCookie) if cursor.is_some() && seen.is_none() => {
                    seen = Some(listing.entries.iter().map(|e| e.name.clone()).collect());
                    cursor = None;
                    cookies.clear();
                    empty_pages = 0;
                    listing.skipped = 0;
                    raw = listing.entries.len();
                    continue;
                }
                Err(e) if !any_page => return Err(e),
                Err(e) => return Ok(stop(listing, e)),
            };
            any_page = true;

            let progressed = !page.entries.is_empty() || page.skipped > 0;
            listing.skipped = listing.skipped.saturating_add(page.skipped);
            raw = raw.saturating_add(page.skipped as usize);
            for entry in page.entries {
                if seen.as_ref().is_some_and(|s| s.contains(&entry.name)) {
                    continue;
                }
                if raw >= limits.max_entries {
                    listing.truncated = true;
                    return Ok(listing);
                }
                raw += 1;
                listing.entries.push(entry);
            }

            let Some(next) = page.next else {
                return Ok(listing);
            };
            if raw >= limits.max_entries {
                listing.truncated = true;
                return Ok(listing);
            }
            if !cookies.insert(next.cookie) {
                return Ok(stop(
                    listing,
                    NfsError::Protocol("directory cookie loop".into()),
                ));
            }
            empty_pages = if progressed { 0 } else { empty_pages + 1 };
            if empty_pages >= 2 {
                return Ok(stop(listing, NfsError::Protocol("no progress".into())));
            }
            cursor = Some(next);
        }
    }
}

impl DirListing {
    /// The single log line for a directory that was truncated, had skipped entries, or
    /// ended early. Silent otherwise.
    pub fn warn_once(&self, host: &str, dir: &str) {
        let mut parts = Vec::new();
        if let Some(e) = &self.incomplete {
            parts.push(format!(
                "listing ended early after {} entries: {e}",
                self.entries.len()
            ));
        } else if self.truncated {
            parts.push(format!(
                "listing truncated at {} entries",
                self.entries.len()
            ));
        }
        if self.skipped > 0 {
            parts.push(format!(
                "{} entries skipped (unsafe names or unusable attributes)",
                self.skipped
            ));
        }
        if parts.is_empty() {
            return;
        }
        tracing::warn!("{host}:{dir}: {}", parts.join("; "));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameCheck {
    Ok,
    DotOrDotDot,
    /// Empty, containing `/` or NUL, or longer than [`MAX_NAME_LEN`].
    Unsafe,
}

/// For names a server sends in a listing.
pub(crate) fn validate_entry_name(name: &[u8]) -> NameCheck {
    match name {
        b"." | b".." => NameCheck::DotOrDotDot,
        _ if name.is_empty() || name.len() > MAX_NAME_LEN || name.contains(&b'/') => {
            NameCheck::Unsafe
        }
        _ if name.contains(&0) => NameCheck::Unsafe,
        _ => NameCheck::Ok,
    }
}

/// Device nodes need explicit numbers; a missing pair is refused rather than sent as 0,0.
pub(crate) fn validate_mknod(kind: NodeKind, spec: Option<(u32, u32)>) -> NfsResult<()> {
    if matches!(kind, NodeKind::Char | NodeKind::Block) && spec.is_none() {
        return Err(NfsError::invalid_argument(
            "a device node needs major and minor numbers",
        ));
    }
    Ok(())
}

/// For names Niffler sends as an argument; `allow_dots` only for `lookup`.
pub(crate) fn validate_arg_name(name: &[u8], allow_dots: bool) -> NfsResult<()> {
    match validate_entry_name(name) {
        NameCheck::Ok => Ok(()),
        NameCheck::DotOrDotDot if allow_dots => Ok(()),
        NameCheck::DotOrDotDot => Err(NfsError::invalid_argument(format!(
            "name {:?} is not allowed here",
            FileName::from(name)
        ))),
        NameCheck::Unsafe => Err(NfsError::invalid_argument(format!(
            "name {:?} is empty, contains '/' or NUL, or is longer than {MAX_NAME_LEN} bytes",
            FileName::from(name)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_names_are_recognized_from_the_server_and_refused_as_arguments() {
        use NameCheck::{DotOrDotDot, Ok, Unsafe};
        for (name, want) in [
            (&b"file.txt"[..], Ok),
            (b".env", Ok),
            (b"..hidden", Ok),
            (b"\xff\x1b", Ok),
            (&[b'n'; 255], Ok),
            (b".", DotOrDotDot),
            (b"..", DotOrDotDot),
            (b"", Unsafe),
            (b"/", Unsafe),
            (b"../etc", Unsafe),
            (b"nul\0", Unsafe),
            (&[b'n'; 256], Unsafe),
        ] {
            assert_eq!(validate_entry_name(name), want, "{name:?}");
            let sendable = [false, true].map(|dots| validate_arg_name(name, dots).is_ok());
            let allowed = [want == Ok, want != Unsafe];
            assert_eq!(sendable, allowed, "{name:?}");
        }
    }
}
