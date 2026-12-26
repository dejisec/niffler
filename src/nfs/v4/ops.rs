//! Handles are export-relative path bytes.

use std::sync::Arc;

use tokio::sync::oneshot;

use super::connector::ListingPermits;
use super::relay::RelayCtl;
use super::session::{Info, child_path, lookup_path};
use super::sys::RawDirent;
use super::worker::{Op, Out, Worker};
use crate::nfs::auth::AuthCreds;
use crate::nfs::error::{NfsError, NfsResult};
use crate::nfs::net::Host;
use crate::nfs::ops::{Closer, NameCheck, NfsOps, validate_arg_name, validate_entry_name};
use crate::nfs::types::{
    CreateMode, DirCursor, DirEntry, DirLimits, DirListing, DirPage, FsStat, IoLimits, NfsAttrs,
    NfsFh, NfsVersion, NodeKind, ReadResult, SetAttrs,
};

pub(crate) struct Nfs4Ops {
    worker: Worker,
    root: NfsFh,
    root_attrs: NfsAttrs,
    limits: IoLimits,
    dir_limits: DirLimits,
    host: Host,
    permits: Arc<ListingPermits>,
    relay: RelayCtl,
    relay_closed: oneshot::Receiver<()>,
}

fn unexpected() -> NfsError {
    NfsError::Internal("unexpected NFSv4 worker reply".into())
}

impl Nfs4Ops {
    pub(super) fn new(
        worker: Worker,
        info: &Info,
        dir_limits: DirLimits,
        host: Host,
        permits: Arc<ListingPermits>,
        relay: RelayCtl,
        relay_closed: oneshot::Receiver<()>,
    ) -> Self {
        Self {
            worker,
            root: NfsFh::new(b"/".to_vec()),
            root_attrs: info.root.clone(),
            limits: IoLimits {
                read_max: info.read_max,
                write_max: info.write_max,
                dir_max: info.read_max,
            },
            dir_limits,
            host,
            permits,
            relay,
            relay_closed,
        }
    }

    async fn attrs(&self, op: Op) -> NfsResult<NfsAttrs> {
        match self.worker.call(op).await? {
            Out::Attrs(a) => Ok(a),
            _ => Err(unexpected()),
        }
    }

    async fn unit(&self, op: Op) -> NfsResult<()> {
        match self.worker.call(op).await? {
            Out::Unit => Ok(()),
            _ => Err(unexpected()),
        }
    }

    async fn created(&self, path: Vec<u8>, op: Op) -> NfsResult<(NfsFh, NfsAttrs)> {
        let attrs = self.attrs(op).await?;
        Ok((NfsFh::new(path), attrs))
    }

    fn child(dir: &NfsFh, name: &[u8]) -> NfsResult<Vec<u8>> {
        validate_arg_name(name, false)?;
        Ok(child_path(dir.as_bytes(), name))
    }

    /// The whole directory in one call: libnfs reads every page before it answers.
    async fn list(&self, dir: &NfsFh) -> NfsResult<DirListing> {
        let max = self.dir_limits.max_entries;
        let _permits = self
            .permits
            .acquire(&self.host, self.dir_limits.timeout)
            .await?;
        let op = Op::List {
            path: dir.as_bytes().to_vec(),
            keep: max.saturating_add(1),
        };
        let Out::Entries(raw) = self.worker.submit(op, self.dir_limits.timeout).await? else {
            return Err(unexpected());
        };
        Ok(listing(dir.as_bytes(), raw, max))
    }
}

/// Unsafe names are counted, never returned; more than `max` raw entries is truncation.
fn listing(dir: &[u8], mut raw: Vec<RawDirent>, max: usize) -> DirListing {
    let truncated = raw.len() > max;
    raw.truncate(max);
    let mut out = DirListing {
        truncated,
        ..DirListing::default()
    };
    for e in raw {
        match validate_entry_name(&e.name) {
            NameCheck::Ok => out.entries.push(DirEntry {
                fh: NfsFh::new(child_path(dir, &e.name)),
                attrs: super::session::attrs(&e.attr),
                name: e.name.into(),
            }),
            NameCheck::DotOrDotDot => {}
            NameCheck::Unsafe => out.skipped = out.skipped.saturating_add(1),
        }
    }
    out
}

#[async_trait::async_trait]
impl NfsOps for Nfs4Ops {
    fn version(&self) -> NfsVersion {
        NfsVersion::V4
    }

    fn root_handle(&self) -> &NfsFh {
        &self.root
    }

    fn root_attrs(&self) -> Option<NfsAttrs> {
        Some(self.root_attrs.clone())
    }

    fn is_usable(&self) -> bool {
        self.worker.is_usable()
    }

    fn dir_limits(&self) -> DirLimits {
        self.dir_limits
    }

    fn io_limits(&self) -> IoLimits {
        self.limits
    }

    fn source_privileged(&self) -> Option<bool> {
        self.relay.source_privileged()
    }

    fn set_auth(&mut self, creds: &AuthCreds) -> NfsResult<()> {
        self.worker.set_auth(creds)
    }

    fn into_closer(self: Box<Self>) -> Closer
    where
        Self: 'static,
    {
        let Self {
            worker,
            relay_closed,
            ..
        } = *self;
        let worker = worker.into_closer();
        Box::pin(async move {
            worker.await;
            let _ = relay_closed.await;
        })
    }

    async fn ping(&mut self) -> NfsResult<()> {
        self.attrs(Op::Lstat(b"/".to_vec())).await.map(drop)
    }

    async fn readdir_page(&mut self, dir: &NfsFh, cursor: Option<DirCursor>) -> NfsResult<DirPage> {
        if cursor.is_some() {
            return Ok(DirPage::default());
        }
        let l = self.list(dir).await?;
        Ok(DirPage {
            entries: l.entries,
            next: None,
            skipped: l.skipped,
        })
    }

    async fn read_dir(&mut self, dir: &NfsFh) -> NfsResult<DirListing> {
        self.list(dir).await
    }

    async fn getattr(&mut self, fh: &NfsFh) -> NfsResult<NfsAttrs> {
        self.attrs(Op::Lstat(fh.as_bytes().to_vec())).await
    }

    async fn lookup(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, true)?;
        let path = lookup_path(dir.as_bytes(), name);
        self.created(path.clone(), Op::Lstat(path)).await
    }

    async fn access(&mut self, fh: &NfsFh, mask: u32) -> NfsResult<u32> {
        match self.worker.call(Op::Access(fh.as_bytes().to_vec())).await? {
            Out::Granted(bits) => Ok(bits & mask),
            _ => Err(unexpected()),
        }
    }

    async fn read(&mut self, fh: &NfsFh, offset: u64, count: u32) -> NfsResult<ReadResult> {
        let op = Op::Read {
            path: fh.as_bytes().to_vec(),
            offset,
            count: count.min(self.limits.read_max),
        };
        match self.worker.call(op).await? {
            Out::Read(r) => Ok(r),
            _ => Err(unexpected()),
        }
    }

    async fn readlink(&mut self, link: &NfsFh) -> NfsResult<Vec<u8>> {
        match self
            .worker
            .call(Op::Readlink(link.as_bytes().to_vec()))
            .await?
        {
            Out::Bytes(b) => Ok(b),
            _ => Err(unexpected()),
        }
    }

    async fn write(&mut self, fh: &NfsFh, offset: u64, data: &[u8]) -> NfsResult<u32> {
        let len = data.len().min(self.limits.write_max as usize);
        let op = Op::Write {
            path: fh.as_bytes().to_vec(),
            offset,
            data: data[..len].to_vec(),
        };
        match self.worker.call(op).await? {
            Out::Written(n) => Ok(n),
            _ => Err(unexpected()),
        }
    }

    async fn create(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        mode: u32,
        how: CreateMode,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        let path = Self::child(dir, name)?;
        let op = Op::Create {
            path: path.clone(),
            mode,
            how,
        };
        self.created(path, op).await
    }

    async fn mkdir(&mut self, dir: &NfsFh, name: &[u8], mode: u32) -> NfsResult<(NfsFh, NfsAttrs)> {
        let path = Self::child(dir, name)?;
        let op = Op::Mkdir {
            path: path.clone(),
            mode,
        };
        self.created(path, op).await
    }

    async fn remove(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        let path = Self::child(dir, name)?;
        self.unit(Op::Remove(path)).await
    }

    async fn rmdir(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        let path = Self::child(dir, name)?;
        self.unit(Op::Rmdir(path)).await
    }

    async fn setattr(&mut self, fh: &NfsFh, attrs: SetAttrs) -> NfsResult<()> {
        self.unit(Op::Setattr {
            path: fh.as_bytes().to_vec(),
            attrs,
        })
        .await
    }

    async fn fsstat(&mut self, fh: &NfsFh) -> NfsResult<FsStat> {
        match self
            .worker
            .call(Op::Statvfs(fh.as_bytes().to_vec()))
            .await?
        {
            Out::Fs(s) => Ok(s),
            _ => Err(unexpected()),
        }
    }

    async fn rename(
        &mut self,
        from_dir: &NfsFh,
        from: &[u8],
        to_dir: &NfsFh,
        to: &[u8],
    ) -> NfsResult<()> {
        let from = Self::child(from_dir, from)?;
        let to = Self::child(to_dir, to)?;
        self.unit(Op::Rename { from, to }).await
    }

    async fn link(&mut self, target: &NfsFh, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        let path = Self::child(dir, name)?;
        self.unit(Op::Link {
            target: target.as_bytes().to_vec(),
            path,
        })
        .await
    }

    async fn symlink(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        target: &[u8],
        _mode: u32,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        let path = Self::child(dir, name)?;
        let op = Op::Symlink {
            target: target.to_vec(),
            path: path.clone(),
        };
        self.created(path, op).await
    }

    async fn mknod(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        kind: NodeKind,
        mode: u32,
        spec: Option<(u32, u32)>,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        let path = Self::child(dir, name)?;
        let op = Op::Mknod {
            path: path.clone(),
            kind,
            mode,
            spec,
        };
        self.created(path, op).await
    }
}
