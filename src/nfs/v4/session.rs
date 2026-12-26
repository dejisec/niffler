//! A `Session` lives on its worker thread.

use std::ffi::{CStr, CString};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use super::relay::RelayCtl;
use super::status::{self, Mapped};
use super::sys::{self, Ctx, Fail, Fh, NifflerAttr};
use super::worker::{Backend, Op, Out};
use crate::nfs::auth::AuthCreds;
use crate::nfs::error::{NfsError, NfsResult, Rejection, text};
use crate::nfs::ops::validate_mknod;
use crate::nfs::types::{
    ACCESS3_DELETE, ACCESS3_EXECUTE, ACCESS3_EXTEND, ACCESS3_LOOKUP, ACCESS3_MODIFY, ACCESS3_READ,
    CreateMode, FsStat, NfsAttrs, NfsFileType, NodeKind, ReadResult, SetAttrs, clamp_mtime,
};

pub(crate) const MAX_PATH: usize = 4096;
const MAX_IO: u32 = 1024 * 1024;
const REPLY_OVERHEAD: u32 = 4096;
const MIN_IO: u32 = 4096;
/// The RPCs of a mount: EXCHANGE_ID/SETCLIENTID, CREATE_SESSION or confirm, the lookups and
/// the root GETATTR.
pub(crate) const CONNECT_RPCS: u32 = 6;
const TEARDOWN_RPCS: u32 = 2;

pub(crate) fn child_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let base = dir.strip_suffix(b"/").unwrap_or(dir);
    let mut path = Vec::with_capacity(base.len() + 1 + name.len());
    path.extend_from_slice(base);
    path.push(b'/');
    path.extend_from_slice(name);
    path
}

/// The parent of a handle path, clamped at the export root.
pub(crate) fn parent_path(dir: &[u8]) -> Vec<u8> {
    let trimmed = dir.strip_suffix(b"/").unwrap_or(dir);
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(0) | None => b"/".to_vec(),
        Some(i) => trimmed[..i].to_vec(),
    }
}

/// The handle path `lookup(dir, name)` names; `.` is `dir` and `..` stops at `/`.
pub(crate) fn lookup_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    match name {
        b"." => dir.to_vec(),
        b".." => parent_path(dir),
        _ => child_path(dir, name),
    }
}

pub(crate) fn c_path(path: &[u8]) -> NfsResult<CString> {
    if path.len() > MAX_PATH {
        return Err(NfsError::Rejected(Rejection::NameTooLong));
    }
    if path.first() != Some(&b'/') {
        return Err(NfsError::invalid_argument("not an NFSv4 handle"));
    }
    CString::new(path).map_err(|_| NfsError::invalid_argument("path contains a NUL byte"))
}

/// The transfer size: the server's (1 MiB when it reports none), at most 1 MiB, and small
/// enough for a reply to fit in `max_reply_bytes`.
pub(crate) fn io_max(advertised: u64, max_reply: u32) -> u32 {
    let advertised = match u32::try_from(advertised) {
        Ok(0) => MAX_IO,
        Ok(n) => n,
        Err(_) => u32::MAX,
    };
    advertised
        .min(MAX_IO)
        .min(max_reply.saturating_sub(REPLY_OVERHEAD))
        .max(MIN_IO)
}

/// A short read below the size is not EOF.
pub(crate) const fn is_eof(offset: u64, n: usize, size: u64) -> bool {
    n == 0 || offset.saturating_add(n as u64) >= size
}

/// libnfs grants R/W/X; NFS asks in ACCESS3 bits.
pub(crate) const fn access_bits(granted: i32, mask: u32) -> u32 {
    let mut bits = 0;
    if granted & sys::ACC_R != 0 {
        bits |= ACCESS3_READ;
    }
    if granted & sys::ACC_W != 0 {
        bits |= ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE;
    }
    if granted & sys::ACC_X != 0 {
        bits |= ACCESS3_LOOKUP | ACCESS3_EXECUTE;
    }
    bits & mask
}

pub(crate) fn attrs(a: &NifflerAttr) -> NfsAttrs {
    NfsAttrs {
        file_type: match a.kind {
            sys::T_REG => NfsFileType::Regular,
            sys::T_DIR => NfsFileType::Directory,
            sys::T_LNK => NfsFileType::Symlink,
            sys::T_BLK => NfsFileType::Block,
            sys::T_CHR => NfsFileType::Char,
            sys::T_FIFO => NfsFileType::Fifo,
            sys::T_SOCK => NfsFileType::Socket,
            _ => NfsFileType::Other,
        },
        size: a.size,
        mode: a.mode & 0o7777,
        uid: a.uid,
        gid: a.gid,
        mtime: clamp_mtime(a.mtime),
        fileid: a.fileid,
        fsid: Some(a.fsid),
    }
}

/// Fifo and socket creation never reaches libnfs, whose v4 MKNOD takes only devices.
pub(crate) fn mknod_type(kind: NodeKind, spec: Option<(u32, u32)>) -> NfsResult<(u32, (u32, u32))> {
    let t = match kind {
        NodeKind::Block => sys::T_BLK,
        NodeKind::Char => sys::T_CHR,
        NodeKind::Fifo | NodeKind::Socket => {
            return Err(NfsError::Rejected(Rejection::NotSupported(
                "FIFO and socket creation over NFSv4".into(),
            )));
        }
    };
    validate_mknod(kind, spec)?;
    Ok((t, spec.unwrap_or_default()))
}

/// The loopback address libnfs dials: the relay in front of the server.
pub(crate) struct Relayed {
    pub port: u16,
    pub ctl: RelayCtl,
    /// Each attempt announces its local port, so the relay admits only that connection.
    pub peers: mpsc::UnboundedSender<u16>,
    /// Dropped once the context is destroyed, which ends the relay.
    pub done: oneshot::Sender<()>,
}

pub(crate) struct Params {
    pub relay: Relayed,
    /// The server, for error messages.
    pub addr: String,
    pub export: CString,
    pub first_minor: u8,
    pub rpc_timeout: Duration,
    pub connect_timeout: Duration,
    pub client_id: CString,
    pub verifier: [u8; 8],
    pub machine: CString,
    pub creds: AuthCreds,
    pub max_reply: u32,
    pub listing_budget: u64,
}

pub(crate) struct Info {
    pub minor: u8,
    pub root: NfsAttrs,
    pub read_max: u32,
    pub write_max: u32,
}

struct CachedFh {
    path: Vec<u8>,
    fh: Fh,
    size: u64,
}

pub(crate) struct Session {
    ctx: Ctx,
    machine: CString,
    read_max: u32,
    write_max: u32,
    cached: Option<CachedFh>,
    healthy: bool,
    started_ms: u64,
    relay: RelayCtl,
    max_reply: u32,
    listing_budget: u64,
    /// Declared after `ctx`, so the relay ends only once the context is destroyed.
    _done: Option<oneshot::Sender<()>>,
}

fn after(started_ms: u64) -> Duration {
    Duration::from_millis(sys::now_ms().saturating_sub(started_ms))
}

/// Tries `first_minor` and then each higher one the library speaks; only `Unsupported`
/// moves on. Every attempt has its own context and they share one deadline.
pub(crate) fn connect(p: Params, deadline: u64) -> NfsResult<(Session, Info)> {
    let caps = sys::caps();
    let mut last = NfsError::Unsupported("minor version".into());
    for minor in p.first_minor..=2 {
        let speaks = match minor {
            0 => true,
            1 => caps & sys::CAP_NFS4_1 != 0,
            _ => caps & sys::CAP_NFS4_2 != 0,
        };
        if !speaks {
            continue;
        }
        match attempt(&p, minor, deadline) {
            Err(NfsError::Unsupported(why)) => {
                tracing::debug!(minor, why, "NFSv4 minor version refused");
                last = NfsError::Unsupported(why);
            }
            Ok((mut session, info)) => {
                session._done = Some(p.relay.done);
                return Ok((session, info));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

fn attempt(p: &Params, minor: u8, deadline: u64) -> NfsResult<(Session, Info)> {
    let started_ms = sys::now_ms();
    let relay = &p.relay.ctl;
    let mount_err = |ctx_err: Fail| {
        if relay.killed() {
            return relay.killed_error(None);
        }
        if let Some(e) = status::connect_error(&ctx_err.text, &p.addr) {
            return e;
        }
        match status::map(ctx_err.rc, &ctx_err.text, "NFSv4 mount", after(started_ms)).err {
            NfsError::NotFound => NfsError::MountRefused("no such export".into()),
            NfsError::Rejected(Rejection::NotDir) => {
                NfsError::MountRefused("export is not a directory".into())
            }
            e => e,
        }
    };
    let mut ctx = Ctx::new().ok_or_else(|| NfsError::LocalResource("libnfs context".into()))?;
    let rpc_ms = u32::try_from(p.rpc_timeout.as_millis()).unwrap_or(u32::MAX);
    let connect_s = u32::try_from(p.connect_timeout.as_secs()).unwrap_or(u32::MAX);
    ctx.configure(
        minor,
        rpc_ms,
        connect_s,
        p.relay.port,
        &p.client_id,
        &p.verifier,
    )
    .map_err(mount_err)?;
    let wire = p.creds.wire_gids();
    ctx.set_identity(&p.machine, p.creds.uid, p.creds.gid, wire)
        .map_err(mount_err)?;
    relay.begin_op(u64::from(p.max_reply) * u64::from(CONNECT_RPCS));
    let local_port = ctx
        .mount_submit(c"127.0.0.1", &p.export)
        .map_err(mount_err)?;
    let _ = p.relay.peers.send(local_port);
    if local_port == 0 {
        return Err(NfsError::Internal("relay peer unknown".into()));
    }
    ctx.mount_finish(deadline).map_err(mount_err)?;
    ctx.set_identity(&p.machine, p.creds.uid, p.creds.gid, wire)
        .map_err(mount_err)?;
    let read_max = io_max(ctx.readmax(), p.max_reply);
    let write_max = io_max(ctx.writemax(), p.max_reply);
    let mut session = Session {
        ctx,
        machine: p.machine.clone(),
        read_max,
        write_max,
        cached: None,
        healthy: true,
        started_ms,
        relay: relay.clone(),
        max_reply: p.max_reply,
        listing_budget: p.listing_budget,
        _done: None,
    };
    let root = session.lstat(b"/", deadline);
    relay.end_op();
    let root = root.map_err(|e| {
        if relay.killed() {
            relay.killed_error(None)
        } else {
            e
        }
    })?;
    Ok((
        session,
        Info {
            minor,
            root,
            read_max,
            write_max,
        },
    ))
}

impl Session {
    fn map(&mut self, f: &Fail, op: &'static str) -> Mapped {
        let m = status::map(f.rc, &f.text, op, after(self.started_ms));
        if m.err.poisons_connection() && !m.reopen {
            self.healthy = false;
        }
        m
    }

    fn err(&mut self, f: &Fail, op: &'static str) -> NfsError {
        let m = self.map(f, op);
        if m.reopen {
            self.healthy = false;
        }
        m.err
    }

    fn lstat(&mut self, path: &[u8], dl: u64) -> NfsResult<NfsAttrs> {
        let c = c_path(path)?;
        self.ctx
            .lstat(&c, dl)
            .map(|a| attrs(&a))
            .map_err(|f| self.err(&f, "getattr"))
    }

    /// Closes the cached read handle when `path` is it or one of its ancestors.
    fn forget(&mut self, path: &[u8], dl: u64) {
        let hit = self.cached.as_ref().is_some_and(|c| {
            c.path == path
                || (c.path.starts_with(path) && c.path.get(path.len()) == Some(&b'/'))
                || path == b"/"
        });
        if hit {
            self.drop_cached(dl);
        }
    }

    fn drop_cached(&mut self, dl: u64) {
        if let Some(c) = self.cached.take()
            && let Err(f) = self.ctx.close(c.fh, dl)
        {
            // A stale stateid fails the CLOSE too; only a lost connection makes it matter.
            let m = self.map(&f, "close");
            tracing::debug!(error = %m.err, "closing the cached NFSv4 read handle failed");
        }
    }

    fn open_cached(&mut self, path: &[u8], dl: u64) -> NfsResult<()> {
        if self.cached.as_ref().is_some_and(|c| c.path == path) {
            return Ok(());
        }
        self.drop_cached(dl);
        let c = c_path(path)?;
        let fh = self
            .ctx
            .open(&c, sys::O_RDONLY, 0, dl)
            .map_err(|f| self.err(&f, "open"))?;
        match self.ctx.fstat(&fh, dl) {
            Ok(a) => {
                self.cached = Some(CachedFh {
                    path: path.to_vec(),
                    fh,
                    size: a.size,
                });
                Ok(())
            }
            Err(f) => {
                let e = self.err(&f, "getattr");
                let _ = self.ctx.close(fh, dl);
                Err(e)
            }
        }
    }

    fn read(&mut self, path: &[u8], offset: u64, count: u32, dl: u64) -> NfsResult<ReadResult> {
        let count = count.min(self.read_max);
        for attempt in 0..2 {
            self.open_cached(path, dl)?;
            let Some(c) = self.cached.as_ref() else {
                return Err(NfsError::Internal("no cached NFSv4 handle".into()));
            };
            let size = c.size;
            match self.ctx.pread(&c.fh, offset, count, dl) {
                Ok(data) => {
                    let eof = is_eof(offset, data.len(), size);
                    return Ok(ReadResult { data, eof });
                }
                Err(f) => {
                    let m = self.map(&f, "read");
                    if m.reopen && attempt == 0 {
                        self.drop_cached(dl);
                        continue;
                    }
                    if m.reopen {
                        self.healthy = false;
                    }
                    return Err(m.err);
                }
            }
        }
        Err(NfsError::ConnectionLost(
            "NFSv4 stateid rejected twice".into(),
        ))
    }

    fn write(&mut self, path: &[u8], offset: u64, data: &[u8], dl: u64) -> NfsResult<u32> {
        self.forget(path, dl);
        let c = c_path(path)?;
        let fh = self
            .ctx
            .open(&c, sys::O_WRONLY | sys::O_SYNC, 0, dl)
            .map_err(|f| self.err(&f, "open"))?;
        let len = data.len().min(self.write_max as usize);
        let written = self.ctx.pwrite(&fh, offset, &data[..len], dl);
        let closed = self.ctx.close(fh, dl);
        let n = written.map_err(|f| self.err(&f, "write"))?;
        closed.map_err(|f| self.err(&f, "close"))?;
        Ok(n)
    }

    fn create(&mut self, path: &[u8], mode: u32, how: CreateMode, dl: u64) -> NfsResult<NfsAttrs> {
        self.forget(path, dl);
        let c = c_path(path)?;
        match self.lstat(path, dl) {
            Ok(_) if how == CreateMode::Exclusive => {
                return Err(NfsError::Rejected(Rejection::Exists));
            }
            Ok(a) if a.is_dir() => return Err(NfsError::Rejected(Rejection::IsDir)),
            Ok(_) => {
                let fh = self
                    .ctx
                    .open(&c, sys::O_WRONLY | sys::O_TRUNC, 0, dl)
                    .map_err(|f| self.err(&f, "create"))?;
                self.ctx.close(fh, dl).map_err(|f| self.err(&f, "close"))?;
            }
            Err(NfsError::NotFound) => {
                // EXCLUSIVE4 leaves the mode unset and keeps its verifier in the times.
                let fh = self
                    .ctx
                    .open(&c, sys::O_CREAT_EXCL | sys::O_WRONLY, mode, dl)
                    .map_err(|f| self.err(&f, "create"))?;
                let fixed = self
                    .ctx
                    .lchmod(&c, mode, dl)
                    .and_then(|()| self.ctx.lutimes(&c, None, dl));
                let closed = self.ctx.close(fh, dl);
                fixed.map_err(|f| self.err(&f, "create"))?;
                closed.map_err(|f| self.err(&f, "close"))?;
            }
            Err(e) => return Err(e),
        }
        self.lstat(path, dl)
    }

    fn setattr(&mut self, path: &[u8], a: &SetAttrs, dl: u64) -> NfsResult<()> {
        self.forget(path, dl);
        let c = c_path(path)?;
        let mut applied: Vec<&str> = Vec::new();
        let partial = |applied: &[&str], field: &str, e: NfsError| {
            if applied.is_empty() {
                return e;
            }
            NfsError::Rejected(Rejection::Server(text(&format!(
                "setattr: {} applied, {field} failed: {e}",
                applied.join(", ")
            ))))
        };
        if let Some(mode) = a.mode {
            self.ctx
                .lchmod(&c, mode, dl)
                .map_err(|f| self.err(&f, "setattr"))
                .map_err(|e| partial(&applied, "mode", e))?;
            applied.push("mode");
        }
        if a.uid.is_some() || a.gid.is_some() {
            self.chown(path, &c, a.uid, a.gid, dl)
                .map_err(|e| partial(&applied, "owner", e))?;
            applied.push("owner");
        }
        if let Some(size) = a.size {
            self.ctx
                .truncate(&c, size, dl)
                .map_err(|f| self.err(&f, "setattr"))
                .map_err(|e| partial(&applied, "size", e))?;
            applied.push("size");
        }
        if let Some(mtime) = a.mtime {
            let t = i64::try_from(mtime).unwrap_or(i64::MAX);
            self.ctx
                .lutimes(&c, Some(t), dl)
                .map_err(|f| self.err(&f, "setattr"))
                .map_err(|e| partial(&applied, "mtime", e))?;
        }
        Ok(())
    }

    /// A missing id is filled from `lstat`, never sent as -1.
    fn chown(
        &mut self,
        path: &[u8],
        c: &CStr,
        uid: Option<u32>,
        gid: Option<u32>,
        dl: u64,
    ) -> NfsResult<()> {
        let cur = match (uid, gid) {
            (Some(_), Some(_)) => None,
            _ => Some(self.lstat(path, dl)?),
        };
        let fill = |want: Option<u32>, have: fn(&NfsAttrs) -> u32| {
            want.or_else(|| cur.as_ref().map(have)).unwrap_or_default()
        };
        let (u, g) = (fill(uid, |a| a.uid), fill(gid, |a| a.gid));
        self.ctx
            .lchown(c, u, g, dl)
            .map_err(|f| self.err(&f, "setattr"))
    }

    fn unit(&mut self, op: &'static str, r: Result<(), Fail>) -> NfsResult<Out> {
        r.map(|()| Out::Unit).map_err(|f| self.err(&f, op))
    }

    fn created(
        &mut self,
        op: &'static str,
        path: &[u8],
        r: Result<(), Fail>,
        dl: u64,
    ) -> NfsResult<Out> {
        r.map_err(|f| self.err(&f, op))?;
        self.lstat(path, dl).map(Out::Attrs)
    }

    fn dispatch(&mut self, op: &Op, dl: u64) -> NfsResult<Out> {
        match op {
            Op::Lstat(p) => self.lstat(p, dl).map(Out::Attrs),
            Op::Access(p) => {
                let c = c_path(p)?;
                self.ctx
                    .access(&c, dl)
                    .map(|g| Out::Granted(access_bits(g, u32::MAX)))
                    .map_err(|f| self.err(&f, "access"))
            }
            Op::Read {
                path,
                offset,
                count,
            } => self.read(path, *offset, *count, dl).map(Out::Read),
            Op::Readlink(p) => {
                let c = c_path(p)?;
                self.ctx
                    .readlink(&c, MAX_PATH as u32, dl)
                    .map(Out::Bytes)
                    .map_err(|f| self.err(&f, "readlink"))
            }
            Op::Write { path, offset, data } => {
                self.write(path, *offset, data, dl).map(Out::Written)
            }
            Op::Create { path, mode, how } => self.create(path, *mode, *how, dl).map(Out::Attrs),
            Op::Mkdir { path, mode } => {
                let c = c_path(path)?;
                let r = self.ctx.mkdir(&c, *mode, dl);
                self.created("mkdir", path, r, dl)
            }
            Op::Symlink { target, path } => {
                let (t, c) = (c_target(target)?, c_path(path)?);
                let r = self.ctx.symlink(&t, &c, dl);
                self.created("symlink", path, r, dl)
            }
            Op::Mknod {
                path,
                kind,
                mode,
                spec,
            } => {
                let (t, dev) = mknod_type(*kind, *spec)?;
                let c = c_path(path)?;
                let r = self.ctx.mknod(&c, t, *mode, dev, dl);
                self.created("mknod", path, r, dl)
            }
            Op::Remove(p) => {
                self.forget(p, dl);
                let c = c_path(p)?;
                let r = self.ctx.unlink(&c, dl);
                self.unit("remove", r)
            }
            Op::Rmdir(p) => {
                self.forget(p, dl);
                let c = c_path(p)?;
                let r = self.ctx.rmdir(&c, dl);
                self.unit("rmdir", r)
            }
            Op::Rename { from, to } => {
                self.forget(from, dl);
                self.forget(to, dl);
                let (f, t) = (c_path(from)?, c_path(to)?);
                let r = self.ctx.rename(&f, &t, dl);
                self.unit("rename", r)
            }
            Op::Link { target, path } => {
                let (t, c) = (c_path(target)?, c_path(path)?);
                let r = self.ctx.link(&t, &c, dl);
                self.unit("link", r)
            }
            Op::Setattr { path, attrs } => self.setattr(path, attrs, dl).map(|()| Out::Unit),
            Op::Statvfs(p) => {
                let c = c_path(p)?;
                self.ctx
                    .statvfs(&c, dl)
                    .map(|s| {
                        Out::Fs(FsStat {
                            total_bytes: s.total,
                            free_bytes: s.free,
                            avail_bytes: s.avail,
                        })
                    })
                    .map_err(|f| self.err(&f, "fsstat"))
            }
            Op::List { path, keep } => {
                let c = c_path(path)?;
                self.ctx
                    .list(&c, *keep, dl)
                    .map(Out::Entries)
                    .map_err(|f| self.err(&f, "directory listing"))
            }
            #[cfg(test)]
            Op::Test(_) => Err(NfsError::Internal("test op".into())),
        }
    }
}

/// A symlink target is any byte string libnfs can carry, not a handle path.
fn c_target(target: &[u8]) -> NfsResult<CString> {
    if target.len() > MAX_PATH {
        return Err(NfsError::Rejected(Rejection::NameTooLong));
    }
    CString::new(target).map_err(|_| NfsError::invalid_argument("symlink target contains NUL"))
}

impl Session {
    fn budget(&self, rpcs: u32) -> u64 {
        u64::from(self.max_reply) * u64::from(rpcs)
    }

    /// Runs `f` under a relay byte budget; a job the relay cut off reports why.
    fn relayed<T>(
        &mut self,
        budget: u64,
        listing: bool,
        f: impl FnOnce(&mut Self) -> NfsResult<T>,
    ) -> NfsResult<T> {
        self.relay.begin_op(budget);
        let res = f(self);
        self.relay.end_op();
        if !self.relay.killed() {
            return res;
        }
        self.healthy = false;
        res.map_err(|_| self.relay.killed_error(listing.then_some(budget)))
    }
}

impl Backend for Session {
    fn run(&mut self, op: &Op, deadline_ms: u64) -> NfsResult<Out> {
        self.started_ms = sys::now_ms();
        let (budget, listing) = match op {
            Op::List { .. } => (self.listing_budget, true),
            _ => (self.budget(op.rpcs()), false),
        };
        self.relayed(budget, listing, |s| s.dispatch(op, deadline_ms))
    }

    fn set_identity(&mut self, creds: &AuthCreds, deadline_ms: u64) -> NfsResult<()> {
        self.started_ms = sys::now_ms();
        self.relayed(self.budget(1), false, |s| {
            s.drop_cached(deadline_ms);
            let machine: &CStr = &s.machine.clone();
            s.ctx
                .set_identity(machine, creds.uid, creds.gid, creds.wire_gids())
                .map_err(|f| s.err(&f, "set identity"))
        })
    }

    fn healthy(&self) -> bool {
        self.healthy
    }

    fn teardown(mut self, graceful: bool, deadline_ms: u64) {
        if graceful {
            self.relay.begin_op(self.budget(TEARDOWN_RPCS));
            self.drop_cached(deadline_ms);
            if let Err(f) = self.ctx.umount(deadline_ms) {
                tracing::debug!(rc = f.rc, error = %text(&f.text), "NFSv4 umount failed");
            }
        }
    }
}

impl Drop for Session {
    /// A handle still cached here belongs to a failed session, so its CLOSE is never sent.
    fn drop(&mut self) {
        if let Some(c) = self.cached.take() {
            let _ = self.ctx.close(c.fh, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_libnfs_cannot_carry_is_refused_and_none_leaves_the_export() {
        for (dir, name, want) in [
            ("/", "..", "/"),
            ("/a", "..", "/"),
            ("/a/b", "..", "/a"),
            ("/a/b/", "..", "/a"),
            ("/a", ".", "/a"),
            ("/", "x", "/x"),
            ("/d/", "x", "/d/x"),
        ] {
            let got = lookup_path(dir.as_bytes(), name.as_bytes());
            assert_eq!(got, want.as_bytes(), "{dir} {name}");
        }

        let long = |n: usize| [&b"/"[..], &vec![b'a'; n - 1]].concat();
        let too_long = Some(NfsError::Rejected(Rejection::NameTooLong));
        let invalid = |e: Option<NfsError>| {
            matches!(e, Some(NfsError::Rejected(Rejection::InvalidArgument(_))))
        };
        assert_eq!(c_path(b"/n-\xff").unwrap().as_bytes(), b"/n-\xff");
        for take in [c_path, c_target] {
            assert_eq!(take(&long(MAX_PATH)).unwrap().as_bytes(), long(MAX_PATH));
            assert_eq!(take(&long(MAX_PATH + 1)).err(), too_long);
            assert!(invalid(take(b"/a\0b").err()));
        }
        assert!(invalid(c_path(b"relative").err()) && invalid(c_path(b"").err()));
        assert_eq!(c_target(b"../up").unwrap().as_bytes(), b"../up");
    }

    #[test]
    fn transfer_sizes_and_end_of_file_follow_the_server_within_bounds() {
        const MIB: u32 = 1024 * 1024;
        for (advertised, max_reply, want) in [
            (0, 64 * MIB, MIB),
            (u64::MAX, 64 * MIB, MIB),
            (65_536, 64 * MIB, 65_536),
            (1, 64 * MIB, 4096),
            (0, MIB, MIB - 4096),
            (0, 0, 4096),
        ] {
            assert_eq!(io_max(advertised, max_reply), want, "{advertised}");
        }
        for (offset, n, size, eof) in [
            (0, 0, 100, true),
            (90, 10, 100, true),
            (0, 200, 100, true),
            (u64::MAX, 1, 0, true),
            // The server may answer with less than it has.
            (0, 50, 100, false),
        ] {
            assert_eq!(is_eof(offset, n, size), eof, "{offset}+{n} of {size}");
        }
    }

    /// Libnfs has no v4 FIFO or socket creation and would make something else.
    #[test]
    fn file_types_devices_and_access_bits_translate_exactly() {
        for (kind, want) in [
            (sys::T_REG, NfsFileType::Regular),
            (sys::T_DIR, NfsFileType::Directory),
            (sys::T_LNK, NfsFileType::Symlink),
            (sys::T_BLK, NfsFileType::Block),
            (sys::T_CHR, NfsFileType::Char),
            (sys::T_FIFO, NfsFileType::Fifo),
            (sys::T_SOCK, NfsFileType::Socket),
            (0, NfsFileType::Other),
            (99, NfsFileType::Other),
        ] {
            let raw = NifflerAttr {
                kind,
                ..NifflerAttr::default()
            };
            assert_eq!(attrs(&raw).file_type, want, "{kind}");
        }
        for kind in [NodeKind::Fifo, NodeKind::Socket] {
            assert!(matches!(
                mknod_type(kind, None),
                Err(NfsError::Rejected(Rejection::NotSupported(_)))
            ));
        }
        let char = mknod_type(NodeKind::Char, Some((1, 3)));
        assert_eq!(char, Ok((sys::T_CHR, (1, 3))));
        let block = mknod_type(NodeKind::Block, Some((8, 0)));
        assert_eq!(block, Ok((sys::T_BLK, (8, 0))));

        let write = ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE;
        let search = ACCESS3_LOOKUP | ACCESS3_EXECUTE;
        for (granted, mask, want) in [
            (0, u32::MAX, 0),
            (sys::ACC_R, u32::MAX, ACCESS3_READ),
            (sys::ACC_W, u32::MAX, write),
            (sys::ACC_X, u32::MAX, search),
            (sys::ACC_R | sys::ACC_W, ACCESS3_MODIFY, ACCESS3_MODIFY),
        ] {
            assert_eq!(access_bits(granted, mask), want, "{granted}");
        }
    }
}
