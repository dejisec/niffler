use tokio::io::{AsyncRead, AsyncWrite};

use super::codec::{
    self, Args, FILE_SYNC, NFS3ERR_NOTSUPP, NFS3ERR_TOOSMALL, Proc, RawPage, Sattr,
};
use crate::nfs::auth::AuthCreds;
use crate::nfs::error::{self, NfsError, NfsResult, Rejection};
use crate::nfs::ops::{NameCheck, NfsOps, validate_arg_name, validate_entry_name, validate_mknod};
use crate::nfs::portmap::PROG_NFS;
use crate::nfs::rpc::{Credential, RpcClient};
use crate::nfs::types::{
    CreateMode, DirCursor, DirEntry, DirLimits, DirPage, FileName, FsStat, IoLimits, NfsAttrs,
    NfsFh, NfsVersion, NodeKind, ReadResult, SetAttrs,
};
use crate::nfs::xdr::Reader;

/// Room for the RPC and result headers around a READ or READDIR payload.
pub(super) const REPLY_OVERHEAD: u32 = 4096;
const DEFAULT_SIZE: u32 = 32 * 1024;
const MIN_IO: u32 = 4096;
const MAX_IO: u32 = 1024 * 1024;

pub(crate) struct Nfs3Ops<S> {
    rpc: RpcClient<S>,
    root: NfsFh,
    root_attrs: Option<NfsAttrs>,
    limits: IoLimits,
    dir_limits: DirLimits,
    readdirplus: bool,
    privileged: Option<bool>,
    machine: String,
    max_reply: u32,
}

/// A listing reply, or a sign that the server does not implement the procedure.
enum Listing {
    Page(RawPage),
    Unsupported,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Nfs3Ops<S> {
    pub(crate) fn new(
        rpc: RpcClient<S>,
        root: NfsFh,
        dir_limits: DirLimits,
        privileged: Option<bool>,
        machine: String,
        max_reply: u32,
    ) -> Self {
        Self {
            rpc,
            root,
            root_attrs: None,
            limits: IoLimits {
                read_max: DEFAULT_SIZE,
                write_max: DEFAULT_SIZE,
                dir_max: DEFAULT_SIZE,
            },
            dir_limits,
            readdirplus: true,
            privileged,
            machine,
            max_reply,
        }
    }

    /// GETATTR on the root, then FSINFO for the transfer sizes. Returns whether a default or
    /// clamp changed what the server advertised.
    pub(crate) async fn init(&mut self) -> NfsResult<bool> {
        let root = self.root.clone();
        self.root_attrs = Some(self.getattr(&root).await?);
        let info = match self.fsinfo(&root).await {
            Ok(info) => Some(info),
            Err(e) if self.rpc.is_poisoned() => return Err(e),
            Err(e) => {
                tracing::debug!(error = %e, "FSINFO failed; using 32 KiB transfers");
                None
            }
        };
        let (limits, adjusted) = io_limits(info.as_ref(), self.max_reply);
        self.limits = limits;
        Ok(adjusted)
    }

    async fn call(&mut self, proc_: Proc, args: Args) -> NfsResult<Vec<u8>> {
        self.rpc
            .call(PROG_NFS, 3, proc_ as u32, &args.into_bytes(), proc_.name())
            .await
    }

    async fn fsinfo(&mut self, fh: &NfsFh) -> NfsResult<codec::FsInfo> {
        let body = self.call(Proc::Fsinfo, Args::new().fh(fh)).await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        codec::fsinfo(&mut r)
    }

    /// The handle and attributes of a new object; a server may omit either.
    async fn resolve_created(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        body: &[u8],
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        let mut r = Reader::new(body);
        codec::ok(&mut r)?;
        match codec::created(&mut r)? {
            (Some(fh), Some(attrs)) => Ok((fh, attrs)),
            (Some(fh), None) => {
                let attrs = self.getattr(&fh).await?;
                Ok((fh, attrs))
            }
            (None, _) => self.lookup(dir, name).await,
        }
    }

    async fn create_guarded(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        mode: u32,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, false)?;
        let args = Args::new()
            .dirop(dir, name)
            .u32(1)
            .sattr(&Sattr::mode(mode));
        let body = self.call(Proc::Create, args).await?;
        self.resolve_created(dir, name, &body).await
    }

    async fn status_only(&mut self, proc_: Proc, args: Args) -> NfsResult<()> {
        let body = self.call(proc_, args).await?;
        codec::ok(&mut Reader::new(&body))
    }

    /// One listing page: READDIRPLUS until the server shows it does not support it. A
    /// TOOSMALL is retried once with the largest reply allowed.
    async fn raw_page(&mut self, dir: &NfsFh, cookie: u64, verf: [u8; 8]) -> NfsResult<RawPage> {
        if self.readdirplus {
            match self.listing(dir, cookie, verf, true).await? {
                Listing::Page(p) => return Ok(p),
                Listing::Unsupported => {
                    tracing::debug!("READDIRPLUS unsupported; listing with READDIR");
                    self.readdirplus = false;
                }
            }
        }
        match self.listing(dir, cookie, verf, false).await? {
            Listing::Page(p) => Ok(p),
            Listing::Unsupported => Err(NfsError::Rejected(Rejection::NotSupported(
                "READDIR".into(),
            ))),
        }
    }

    async fn listing(
        &mut self,
        dir: &NfsFh,
        cookie: u64,
        verf: [u8; 8],
        plus: bool,
    ) -> NfsResult<Listing> {
        let mut maxcount = self.limits.dir_max;
        let mut retried = false;
        loop {
            let args = Args::new().fh(dir).u64(cookie).fixed(&verf);
            let (proc_, args) = if plus {
                (Proc::Readdirplus, args.u32(maxcount / 4).u32(maxcount))
            } else {
                (Proc::Readdir, args.u32(maxcount))
            };
            let body = match self.call(proc_, args).await {
                Err(NfsError::Unsupported(_)) => return Ok(Listing::Unsupported),
                other => other?,
            };
            let mut r = Reader::new(&body);
            match r.u32()? {
                codec::NFS3_OK => return codec::listing(&mut r, plus).map(Listing::Page),
                NFS3ERR_NOTSUPP => return Ok(Listing::Unsupported),
                NFS3ERR_TOOSMALL if !retried => {
                    retried = true;
                    maxcount = self.max_reply.saturating_sub(REPLY_OVERHEAD);
                }
                NFS3ERR_TOOSMALL => {
                    return Err(NfsError::Rejected(Rejection::Server(
                        "directory entry larger than the reply limit".into(),
                    )));
                }
                status => return Err(error::from_nfsstat3(status)),
            }
        }
    }

    /// The handle and attributes of a listed entry; `None` when they cannot be recovered and
    /// the connection is still usable.
    async fn recover(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        fh: Option<NfsFh>,
        attrs: Option<NfsAttrs>,
    ) -> NfsResult<Option<(NfsFh, NfsAttrs)>> {
        let got = match (fh, attrs) {
            (Some(fh), Some(attrs)) => return Ok(Some((fh, attrs))),
            (Some(fh), None) => self.getattr(&fh).await.map(|a| (fh, a)),
            (None, _) => self.lookup(dir, name).await,
        };
        match got {
            Ok(entry) => Ok(Some(entry)),
            Err(e) if self.rpc.is_poisoned() => Err(e),
            Err(e) => {
                tracing::debug!(name = %FileName::from(name), error = %e, "listed entry skipped");
                Ok(None)
            }
        }
    }

    async fn commit(&mut self, fh: &NfsFh, offset: u64, count: u32) -> NfsResult<[u8; 8]> {
        let body = self
            .call(Proc::Commit, Args::new().fh(fh).u64(offset).u32(count))
            .await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        codec::commit(&mut r)
    }
}

/// Transfer sizes from FSINFO: the preferred size, else the maximum, else 32 KiB; clamped to
/// 4 KiB..=min(1 MiB, max_reply - 4 KiB) and rounded down to the server's multiple. The flag
/// is set when a default or clamp replaced what the server advertised.
pub(super) fn io_limits(info: Option<&codec::FsInfo>, max_reply: u32) -> (IoLimits, bool) {
    let Some(info) = info else {
        return (
            IoLimits {
                read_max: DEFAULT_SIZE,
                write_max: DEFAULT_SIZE,
                dir_max: DEFAULT_SIZE,
            },
            false,
        );
    };
    let ceiling = MAX_IO
        .min(max_reply.saturating_sub(REPLY_OVERHEAD))
        .max(MIN_IO);
    let mut adjusted = false;
    let mut size = |pref: u32, max: u32, mult: u32| {
        let advertised = match (pref, max) {
            (0, 0) => None,
            (0, m) => Some(m),
            (p, 0) => Some(p),
            (p, m) => Some(p.min(m)),
        };
        let v = advertised.unwrap_or(DEFAULT_SIZE).clamp(MIN_IO, ceiling);
        adjusted |= advertised != Some(v);
        match v.checked_rem(mult) {
            Some(rem) if mult <= v && v - rem >= MIN_IO => v - rem,
            _ => v,
        }
    };
    let read_max = size(info.rtpref, info.rtmax, info.rtmult);
    let write_max = size(info.wtpref, info.wtmax, info.wtmult);
    let dir = if info.dtpref == 0 {
        DEFAULT_SIZE
    } else {
        info.dtpref
    };
    let dir_max = dir.clamp(DEFAULT_SIZE, MAX_IO).min(ceiling);
    adjusted |= dir_max != info.dtpref;
    (
        IoLimits {
            read_max,
            write_max,
            dir_max,
        },
        adjusted,
    )
}

pub(super) fn sys_credential(machine: &str, creds: &AuthCreds) -> Credential {
    Credential::Sys {
        machine: machine.to_owned(),
        uid: creds.uid,
        gid: creds.gid,
        gids: creds.wire_gids().to_vec(),
    }
}

#[async_trait::async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> NfsOps for Nfs3Ops<S> {
    fn version(&self) -> NfsVersion {
        NfsVersion::V3
    }

    fn root_handle(&self) -> &NfsFh {
        &self.root
    }

    fn root_attrs(&self) -> Option<NfsAttrs> {
        self.root_attrs.clone()
    }

    fn is_usable(&self) -> bool {
        !self.rpc.is_poisoned()
    }

    fn dir_limits(&self) -> DirLimits {
        self.dir_limits
    }

    fn io_limits(&self) -> IoLimits {
        self.limits
    }

    fn source_privileged(&self) -> Option<bool> {
        self.privileged
    }

    fn set_auth(&mut self, creds: &AuthCreds) -> NfsResult<()> {
        self.rpc
            .set_credential(sys_credential(&self.machine, creds));
        Ok(())
    }

    async fn ping(&mut self) -> NfsResult<()> {
        self.call(Proc::Null, Args::new()).await.map(drop)
    }

    async fn readdir_page(&mut self, dir: &NfsFh, cursor: Option<DirCursor>) -> NfsResult<DirPage> {
        let (cookie, verf) = cursor.map_or((0, [0; 8]), |c| (c.cookie, c.verifier));
        let raw = self.raw_page(dir, cookie, verf).await?;
        let mut page = DirPage::default();
        let mut last = cookie;
        for e in raw.entries {
            last = e.cookie;
            match validate_entry_name(&e.name) {
                NameCheck::DotOrDotDot => continue,
                NameCheck::Unsafe => {
                    page.skipped += 1;
                    continue;
                }
                NameCheck::Ok => {}
            }
            match self.recover(dir, &e.name, e.fh, e.attrs).await? {
                Some((fh, attrs)) => page.entries.push(DirEntry {
                    name: FileName::from(e.name),
                    fh,
                    attrs,
                }),
                None => page.skipped += 1,
            }
        }
        page.next = (!raw.eof).then_some(DirCursor {
            cookie: last,
            verifier: raw.verifier,
        });
        Ok(page)
    }

    async fn getattr(&mut self, fh: &NfsFh) -> NfsResult<NfsAttrs> {
        let body = self.call(Proc::Getattr, Args::new().fh(fh)).await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        codec::fattr3(&mut r)
    }

    async fn lookup(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, true)?;
        let body = self
            .call(Proc::Lookup, Args::new().dirop(dir, name))
            .await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        match codec::lookup(&mut r)? {
            (fh, Some(attrs)) => Ok((fh, attrs)),
            (fh, None) => {
                let attrs = self.getattr(&fh).await?;
                Ok((fh, attrs))
            }
        }
    }

    async fn access(&mut self, fh: &NfsFh, mask: u32) -> NfsResult<u32> {
        let body = self
            .call(Proc::Access, Args::new().fh(fh).u32(mask))
            .await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        Ok(codec::access(&mut r)? & mask)
    }

    async fn read(&mut self, fh: &NfsFh, offset: u64, count: u32) -> NfsResult<ReadResult> {
        let count = count.min(self.limits.read_max);
        let body = self
            .call(Proc::Read, Args::new().fh(fh).u64(offset).u32(count))
            .await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        let (data, eof) = codec::read(&mut r, count)?;
        Ok(ReadResult { data, eof })
    }

    async fn readlink(&mut self, link: &NfsFh) -> NfsResult<Vec<u8>> {
        let body = self.call(Proc::Readlink, Args::new().fh(link)).await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        codec::readlink(&mut r)
    }

    async fn write(&mut self, fh: &NfsFh, offset: u64, data: &[u8]) -> NfsResult<u32> {
        let len = data.len().min(self.limits.write_max as usize);
        let sent = u32::try_from(len).unwrap_or(self.limits.write_max);
        let args = Args::new()
            .fh(fh)
            .u64(offset)
            .u32(sent)
            .u32(FILE_SYNC)
            .opaque(&data[..len]);
        let body = self.call(Proc::Write, args).await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        let reply = codec::write(&mut r)?;
        if (reply.count == 0 && sent > 0) || reply.count > sent {
            return Err(NfsError::Protocol(format!(
                "WRITE reported {} bytes for {sent} sent",
                reply.count
            )));
        }
        if reply.committed < FILE_SYNC {
            let committed = self.commit(fh, offset, reply.count).await?;
            if committed != reply.verifier {
                return Err(NfsError::Transient("server restarted during write".into()));
            }
        }
        Ok(reply.count)
    }

    async fn create(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        mode: u32,
        how: CreateMode,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        match self.create_guarded(dir, name, mode).await {
            Err(NfsError::Rejected(Rejection::Exists)) if how == CreateMode::Truncate => {
                let (fh, attrs) = self.lookup(dir, name).await?;
                if !attrs.is_file() {
                    return Err(NfsError::Rejected(Rejection::Exists));
                }
                self.setattr(
                    &fh,
                    SetAttrs {
                        size: Some(0),
                        ..SetAttrs::default()
                    },
                )
                .await?;
                let attrs = self.getattr(&fh).await?;
                Ok((fh, attrs))
            }
            other => other,
        }
    }

    async fn mkdir(&mut self, dir: &NfsFh, name: &[u8], mode: u32) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, false)?;
        let args = Args::new().dirop(dir, name).sattr(&Sattr::mode(mode));
        let body = self.call(Proc::Mkdir, args).await?;
        self.resolve_created(dir, name, &body).await
    }

    async fn remove(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        validate_arg_name(name, false)?;
        self.status_only(Proc::Remove, Args::new().dirop(dir, name))
            .await
    }

    async fn rmdir(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        validate_arg_name(name, false)?;
        self.status_only(Proc::Rmdir, Args::new().dirop(dir, name))
            .await
    }

    async fn setattr(&mut self, fh: &NfsFh, attrs: SetAttrs) -> NfsResult<()> {
        let (sattr, clamped) = Sattr::from_set(&attrs);
        if clamped {
            tracing::debug!(
                mtime = attrs.mtime,
                "mtime clamped to the NFSv3 limit of u32::MAX seconds"
            );
        }
        let args = Args::new().fh(fh).sattr(&sattr).u32(0);
        self.status_only(Proc::Setattr, args).await
    }

    async fn fsstat(&mut self, fh: &NfsFh) -> NfsResult<FsStat> {
        let body = self.call(Proc::Fsstat, Args::new().fh(fh)).await?;
        let mut r = Reader::new(&body);
        codec::ok(&mut r)?;
        let (total_bytes, free_bytes, avail_bytes) = codec::fsstat(&mut r)?;
        Ok(FsStat {
            total_bytes,
            free_bytes,
            avail_bytes,
        })
    }

    async fn rename(
        &mut self,
        from_dir: &NfsFh,
        from: &[u8],
        to_dir: &NfsFh,
        to: &[u8],
    ) -> NfsResult<()> {
        validate_arg_name(from, false)?;
        validate_arg_name(to, false)?;
        let args = Args::new().dirop(from_dir, from).dirop(to_dir, to);
        self.status_only(Proc::Rename, args).await
    }

    async fn link(&mut self, target: &NfsFh, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        validate_arg_name(name, false)?;
        let args = Args::new().fh(target).dirop(dir, name);
        self.status_only(Proc::Link, args).await
    }

    async fn symlink(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        target: &[u8],
        mode: u32,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, false)?;
        let args = Args::new()
            .dirop(dir, name)
            .sattr(&Sattr::mode(mode))
            .opaque(target);
        let body = self.call(Proc::Symlink, args).await?;
        self.resolve_created(dir, name, &body).await
    }

    async fn mknod(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        kind: NodeKind,
        mode: u32,
        spec: Option<(u32, u32)>,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, false)?;
        validate_mknod(kind, spec)?;
        let args = Args::new().dirop(dir, name).mknod(kind, mode, spec);
        let body = self.call(Proc::Mknod, args).await?;
        self.resolve_created(dir, name, &body).await
    }
}
