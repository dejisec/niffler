//! Holders of one lease for a whole command: nothing else leases while they live.

use std::sync::Arc;
use std::time::Duration;

use crate::discovery::harvest::first_page;
use crate::discovery::misconfig::root_squash::{
    AccessProbe, collect_candidates, root_squash_probe_switching,
};
use crate::nfs::{AuthCreds, CreateMode, NfsAttrs, NfsFh, NfsVersion, ReadResult};
use crate::pipeline::Lease;
use crate::shell::cleanup::PendingId;
use crate::shell::cmd::Cx;
use crate::shell::error::ShellError;
use crate::shell::session::{OpFail, OpKind, OpLabel, Via, guarded};

async fn getattr(
    lease: &mut Lease,
    cx: &Cx,
    limit: Duration,
    fh: &NfsFh,
) -> Result<NfsAttrs, OpFail> {
    guarded(lease, &cx.cancel, limit, &mut |o| {
        let fh = fh.clone();
        Box::pin(async move { o.getattr(&fh).await })
    })
    .await
}

/// A file read in order on the lease that answered its first READ.
pub(crate) struct FileReader {
    lease: Lease,
    fh: NfsFh,
    offset: u64,
    pub size: u64,
    chunk: u32,
    eof: bool,
    pub as_creds: Option<Arc<AuthCreds>>,
    limit: Duration,
    label: OpLabel,
    first: Option<Vec<u8>>,
}

impl FileReader {
    pub(crate) fn new(
        lease: Lease,
        fh: NfsFh,
        size: u64,
        chunk: u32,
        limit: Duration,
        label: OpLabel,
        first: Via<ReadResult>,
    ) -> Result<Self, ShellError> {
        let mut r = Self {
            lease,
            fh,
            offset: 0,
            size,
            chunk,
            eof: false,
            as_creds: first.as_creds,
            limit,
            label,
            first: None,
        };
        let data = r.accept(first.value, chunk)?;
        r.first = Some(data);
        Ok(r)
    }

    fn accept(&mut self, r: ReadResult, asked: u32) -> Result<Vec<u8>, ShellError> {
        let n = r.data.len();
        if n > asked as usize {
            return Err(ShellError::Protocol(
                "server returned more bytes than requested".into(),
            ));
        }
        if n == 0 && !r.eof {
            return Err(ShellError::Protocol(format!(
                "server returned no data before EOF at offset {}",
                self.offset
            )));
        }
        self.offset = self
            .offset
            .checked_add(n as u64)
            .ok_or_else(|| ShellError::Protocol("read offset overflow".into()))?;
        self.eof = r.eof;
        Ok(r.data)
    }

    /// The next piece of at most `max` bytes (the first piece may be one chunk), or `None`
    /// after EOF.
    pub(crate) async fn next(&mut self, cx: &Cx, max: u32) -> Result<Option<Vec<u8>>, ShellError> {
        if let Some(first) = self.first.take()
            && (!first.is_empty() || !self.eof)
        {
            return Ok(Some(first));
        }
        if self.eof {
            return Ok(None);
        }
        let ask = self.chunk.min(max).max(1);
        let (fh, offset) = (self.fh.clone(), self.offset);
        let r = guarded(&mut self.lease, &cx.cancel, self.limit, &mut |o| {
            let fh = fh.clone();
            Box::pin(async move { o.read(&fh, offset, ask).await })
        })
        .await
        .map_err(|f| f.into_error(&self.label, OpKind::Read, self.limit))?;
        let data = self.accept(r, ask)?;
        Ok(if data.is_empty() { None } else { Some(data) })
    }

    /// The file's size as the server reports it now, asked on the same lease.
    pub(crate) async fn size_now(&mut self, cx: &Cx) -> Result<u64, ShellError> {
        getattr(&mut self.lease, cx, self.limit, &self.fh)
            .await
            .map(|a| a.size)
            .map_err(|f| f.into_error(&self.label, OpKind::Read, self.limit))
    }

    pub(crate) const fn at_eof(&self) -> bool {
        self.eof && self.first.is_none()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PutMode {
    New,
    Replace,
}

/// A remote file written in order on one lease as the session's identity.
pub(crate) struct FileWriter {
    lease: Lease,
    fh: NfsFh,
    offset: u64,
    limit: Duration,
    label: OpLabel,
    pending: PendingId,
}

impl FileWriter {
    pub(crate) const fn new(
        lease: Lease,
        fh: NfsFh,
        limit: Duration,
        label: OpLabel,
        pending: PendingId,
    ) -> Self {
        Self {
            lease,
            fh,
            offset: 0,
            limit,
            label,
            pending,
        }
    }

    /// Writes all of `data` at the current offset; the server may take less per WRITE (its
    /// `write_max`), and the rest is sent again. A count of 0, or more than was sent, is a
    /// protocol error.
    pub(crate) async fn write_all(&mut self, cx: &Cx, data: &[u8]) -> Result<(), ShellError> {
        let data: Arc<[u8]> = Arc::from(data);
        let mut done = 0usize;
        while done < data.len() {
            let (fh, offset, start) = (self.fh.clone(), self.offset, done);
            let piece = Arc::clone(&data);
            let n = guarded(&mut self.lease, &cx.cancel, self.limit, &mut |o| {
                let (fh, piece) = (fh.clone(), Arc::clone(&piece));
                Box::pin(async move { o.write(&fh, offset, &piece[start..]).await })
            })
            .await
            .map_err(|f| f.into_error(&self.label, OpKind::Mutate, self.limit))?;
            let n = n as usize;
            if n == 0 {
                return Err(ShellError::Protocol(format!(
                    "server accepted 0 bytes at offset {offset}"
                )));
            }
            if n > data.len() - done {
                return Err(ShellError::Protocol(
                    "server reported more bytes written than sent".into(),
                ));
            }
            done += n;
            self.offset = offset
                .checked_add(n as u64)
                .ok_or_else(|| ShellError::Protocol("write offset overflow".into()))?;
        }
        Ok(())
    }

    /// The file's attributes after the last write, read on the same lease, and the
    /// registration to settle now that the transfer is complete.
    pub(crate) async fn finish(mut self, cx: &Cx) -> Result<(NfsAttrs, PendingId), ShellError> {
        let attrs = getattr(&mut self.lease, cx, self.limit, &self.fh)
            .await
            .map_err(|f| f.into_error(&self.label, OpKind::Read, self.limit))?;
        Ok((attrs, self.pending))
    }
}

/// The squash test's one lease, checked out as uid 0. Every operation goes through
/// `guarded`; the ACCESS differential switches identities on this same connection.
pub(crate) struct SquashProbe {
    lease: Lease,
    limit: Duration,
}

impl SquashProbe {
    pub(crate) const fn new(lease: Lease, limit: Duration) -> Self {
        Self { lease, limit }
    }

    pub(crate) async fn getattr(&mut self, cx: &Cx, fh: &NfsFh) -> Result<NfsAttrs, OpFail> {
        getattr(&mut self.lease, cx, self.limit, fh).await
    }

    pub(crate) async fn create(
        &mut self,
        cx: &Cx,
        dir: &NfsFh,
        name: &str,
    ) -> Result<NfsAttrs, OpFail> {
        let (dir, name) = (dir.clone(), name.to_owned());
        guarded(&mut self.lease, &cx.cancel, self.limit, &mut |o| {
            let (dir, name) = (dir.clone(), name.clone());
            Box::pin(async move {
                o.create(&dir, name.as_bytes(), 0o600, CreateMode::Exclusive)
                    .await
                    .map(|(_, attrs)| attrs)
            })
        })
        .await
    }

    pub(crate) async fn remove(&mut self, cx: &Cx, dir: &NfsFh, name: &str) -> Result<(), OpFail> {
        let (dir, name) = (dir.clone(), name.to_owned());
        guarded(&mut self.lease, &cx.cancel, self.limit, &mut |o| {
            let (dir, name) = (dir.clone(), name.clone());
            Box::pin(async move { o.remove(&dir, name.as_bytes()).await })
        })
        .await
    }

    /// Single-session root-squash check from `start` (handle, attributes, display path): list as
    /// `identity`, then ACCESS as uid 0 and as nobody on each private object found, then back to
    /// `identity`. Each RPC gets `limits.0`, the whole check `limits.1`.
    pub(crate) async fn access_differential(
        &mut self,
        cx: &Cx,
        start: (&NfsFh, &NfsAttrs, &str),
        identity: &Arc<AuthCreds>,
        version: NfsVersion,
        (rpc, budget): (Duration, Duration),
    ) -> Result<Vec<AccessProbe>, OpFail> {
        self.lease.set_creds(identity).map_err(OpFail::Nfs)?;
        let (fh, attrs, prefix) = (start.0.clone(), start.1.clone(), start.2.to_owned());
        let identity = Arc::clone(identity);
        guarded(&mut self.lease, &cx.cancel, budget, &mut |o| {
            let (fh, attrs, prefix, identity) = (
                fh.clone(),
                attrs.clone(),
                prefix.clone(),
                Arc::clone(&identity),
            );
            Box::pin(async move {
                let page = first_page(&mut *o, &fh).await?;
                let mut cands =
                    collect_candidates(&mut *o, &fh, Some(&attrs), &page, version, rpc).await;
                for c in &mut cands {
                    c.path = below(&prefix, &c.path);
                }
                Ok(root_squash_probe_switching(&mut *o, &cands, &identity, rpc).await)
            })
        })
        .await
    }
}

/// `rel` (`/` or `/x/y`, relative to `start`) as a path below `start`.
fn below(start: &str, rel: &str) -> String {
    match (start.trim_end_matches('/'), rel) {
        ("", _) => rel.to_owned(),
        (s, "/") => s.to_owned(),
        (s, r) => format!("{s}{r}"),
    }
}
