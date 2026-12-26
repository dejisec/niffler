use std::io;

use super::fault::{Call, FaultAction, FaultOp};
use super::model::{
    Caller, ExportModel, Fired, Kind, NFS_PORT, NodeRef, R, W, X, export_key, join, now, permits,
};
use super::{ConnectRecord, FakeServer, OpRecord};
use crate::nfs::auth::AuthCreds;
use crate::nfs::connector::NfsConnector;
use crate::nfs::error::{NfsError, NfsResult, Rejection};
use crate::nfs::ops::{
    Closer, NameCheck, NfsOps, validate_arg_name, validate_entry_name, validate_mknod,
};
use crate::nfs::options::ConnectOptions;
use crate::nfs::types::{
    ACCESS3_DELETE, ACCESS3_EXECUTE, ACCESS3_EXTEND, ACCESS3_LOOKUP, ACCESS3_MODIFY, ACCESS3_READ,
    CreateMode, DirCursor, DirEntry, DirLimits, DirPage, FileName, FsStat, IoLimits, NfsAttrs,
    NfsFh, NfsVersion, NodeKind, ReadResult, SetAttrs,
};

const IO_LIMITS: IoLimits = IoLimits {
    read_max: 1 << 20,
    write_max: 1 << 20,
    dir_max: 32 * 1024,
};
const MAX_FILE: u64 = 1 << 30;
const VERIFIER: [u8; 8] = *b"fakeverf";
const PROG_NFS: u32 = 100_003;

/// Runs the action of a fired rule that acts before the operation; shaping actions are
/// handed back for the operation body.
pub(super) async fn pre(fired: Option<Fired>, op: FaultOp) -> NfsResult<Option<FaultAction>> {
    let Some(Fired { action, release }) = fired else {
        return Ok(None);
    };
    match action {
        FaultAction::Error(e) => Err(e),
        FaultAction::Delay(d) => {
            tokio::time::sleep(d).await;
            Ok(None)
        }
        FaultAction::Hang => {
            if let Some(mut rx) = release
                && rx.changed().await.is_ok()
            {
                return Err(NfsError::ConnectionLost(
                    "hung call released by the fake server".into(),
                ));
            }
            std::future::pending().await
        }
        FaultAction::DropConnection => Err(NfsError::ConnectionLost(
            "connection dropped by the fake server".into(),
        )),
        FaultAction::Panic => panic!("fake NFS: injected panic in {op:?}"),
        FaultAction::Emfile => Err(NfsError::LocalResource("too many open files".into())),
        shape => Ok(Some(shape)),
    }
}

pub(super) fn unreachable_host(host: &str, port: u16, known: bool) -> NfsError {
    let (kind, detail) = if known {
        (io::ErrorKind::HostUnreachable, "host unreachable")
    } else {
        (io::ErrorKind::ConnectionRefused, "no such host")
    };
    NfsError::Connect {
        addr: format!("{host}:{port}"),
        kind,
        detail: detail.to_owned(),
    }
}

pub(super) fn refused(host: &str, port: u16) -> NfsError {
    NfsError::Connect {
        addr: format!("{host}:{port}"),
        kind: io::ErrorKind::ConnectionRefused,
        detail: "connection refused".to_owned(),
    }
}

pub(super) struct FakeConnector {
    server: FakeServer,
    version: NfsVersion,
    opts: ConnectOptions,
}

impl FakeConnector {
    pub(super) const fn new(server: FakeServer, version: NfsVersion, opts: ConnectOptions) -> Self {
        Self {
            server,
            version,
            opts,
        }
    }

    fn privileged(&self, m: &super::model::Model) -> NfsResult<Option<bool>> {
        let proxied = self.opts.proxy.is_some();
        let caps = m.port_caps;
        let reserved = self
            .opts
            .privileged_port
            .resolve(proxied, || caps)
            .map_err(|e| NfsError::PrivilegedPort(e.to_string()))?;
        Ok((!proxied).then_some(reserved))
    }

    async fn stage(
        &self,
        op: FaultOp,
        host: &str,
        export: &str,
        creds: &AuthCreds,
    ) -> NfsResult<()> {
        let key = export_key(export);
        let action = self.server.lock().begin(&Call {
            op,
            host,
            export: Some(&key),
            path: b"",
            uid: Some(creds.uid),
        });
        let r = pre(action, op).await.map(drop);
        if let Err(e) = &r {
            self.record(op, host, export, creds, Some(e.clone()));
        }
        r
    }

    fn record(
        &self,
        op: FaultOp,
        host: &str,
        export: &str,
        creds: &AuthCreds,
        error: Option<NfsError>,
    ) {
        self.server.lock().record(OpRecord {
            host: host.to_owned(),
            export: export.to_owned(),
            op,
            path: Vec::new(),
            uid: creds.uid,
            error,
        });
    }

    fn reach(&self, host: &str) -> NfsResult<Option<bool>> {
        let m = self.server.lock();
        let h = m
            .hosts
            .get(host)
            .filter(|h| !h.unreachable)
            .ok_or_else(|| unreachable_host(host, NFS_PORT, m.hosts.contains_key(host)))?;
        if !h.versions.contains(&self.version) {
            return Err(NfsError::ProgramUnavailable {
                prog: PROG_NFS,
                vers: match self.version {
                    NfsVersion::V3 => 3,
                    NfsVersion::V4 => 4,
                },
            });
        }
        if let Some((_, e)) = h.connect_errors.iter().find(|(v, _)| *v == self.version) {
            return Err(e.clone());
        }
        self.privileged(&m)
    }

    fn mount(
        &self,
        host: &str,
        export: &str,
        creds: &AuthCreds,
        privileged: Option<bool>,
    ) -> NfsResult<FakeOps> {
        let key = export_key(export);
        let mut m = self.server.lock();
        let e = m
            .export(host, &key)
            .ok_or_else(|| NfsError::MountRefused("no such export".into()))?;
        if let Some(err) = &e.opts.mount_error {
            return Err(err.clone());
        }
        if e.opts.deny_mount_if.as_ref().is_some_and(|f| f(creds)) {
            return Err(NfsError::MountRefused("access denied by server".into()));
        }
        if e.opts.secure_port && privileged != Some(true) {
            return Err(NfsError::MountRefused(
                "access denied by server: source port is not reserved".into(),
            ));
        }
        let root = e.root_ref();
        let path_handles =
            self.version == NfsVersion::V4 && m.hosts.get(host).is_some_and(|h| h.v4_path_handles);
        let root_fh = if path_handles {
            NfsFh::new(b"/".to_vec())
        } else {
            e.handle(root)
        };
        let no_fsid =
            self.version == NfsVersion::V4 && m.hosts.get(host).is_some_and(|h| h.v4_no_fsid);
        let mut root_attrs = e.attrs(root);
        if no_fsid {
            root_attrs.fsid = None;
        }
        let id = m.open_conn(host);
        let version = self.version;
        m.bump(host, |s| {
            s.connects += 1;
            *s.connects_by_version.entry(version).or_default() += 1;
            s.live += 1;
            s.max_live = s.max_live.max(s.live);
            s.umounts += 1;
        });
        m.connects.push(ConnectRecord {
            host: host.to_owned(),
            export: export.to_owned(),
            version: Some(version),
        });
        Ok(FakeOps {
            server: self.server.clone(),
            id,
            host: host.to_owned(),
            export: export.to_owned(),
            key,
            version,
            creds: creds.clone(),
            privileged,
            dir_limits: self.opts.dir_limits(),
            root: root_fh,
            root_attrs,
            path_handles,
            no_fsid,
        })
    }
}

#[async_trait::async_trait]
impl NfsConnector for FakeConnector {
    fn version(&self) -> NfsVersion {
        self.version
    }

    async fn connect(
        &self,
        host: &str,
        export: &str,
        creds: &AuthCreds,
    ) -> NfsResult<Box<dyn NfsOps>> {
        self.stage(FaultOp::Connect, host, export, creds).await?;
        let privileged = self.reach(host).inspect_err(|e| {
            self.record(FaultOp::Connect, host, export, creds, Some(e.clone()));
        })?;
        self.record(FaultOp::Connect, host, export, creds, None);
        self.stage(FaultOp::Mount, host, export, creds).await?;
        let r = self.mount(host, export, creds, privileged);
        self.record(
            FaultOp::Mount,
            host,
            export,
            creds,
            r.as_ref().err().cloned(),
        );
        Ok(Box::new(r?))
    }
}

/// Counts an operation in flight; dropped before completion, it cancels the call and
/// poisons the connection.
struct InFlight {
    server: FakeServer,
    id: u64,
    host: String,
    hung: bool,
    done: bool,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut m = self.server.lock();
        m.bump(&self.host, |s| s.in_flight = s.in_flight.saturating_sub(1));
        if !self.done {
            m.cancel(self.id, self.hung);
        }
    }
}

pub(super) struct FakeOps {
    server: FakeServer,
    id: u64,
    host: String,
    export: String,
    key: Vec<u8>,
    version: NfsVersion,
    creds: AuthCreds,
    privileged: Option<bool>,
    dir_limits: DirLimits,
    root: NfsFh,
    root_attrs: NfsAttrs,
    path_handles: bool,
    no_fsid: bool,
}

impl Drop for FakeOps {
    fn drop(&mut self) {
        self.server.lock().close_conn(self.id);
    }
}

type Body<'a, T> =
    Box<dyn FnOnce(&mut ExportModel, &Caller, Option<FaultAction>) -> NfsResult<T> + Send + 'a>;

impl FakeOps {
    fn record(&self, op: FaultOp, path: Vec<u8>, error: Option<NfsError>) -> OpRecord {
        OpRecord {
            host: self.host.clone(),
            export: self.export.clone(),
            op,
            path,
            uid: self.creds.uid,
            error,
        }
    }

    /// Fault matching, accounting, poison and the journal around one operation. `target`
    /// names the path the rules and the journal see.
    async fn run<T: Send>(
        &mut self,
        op: FaultOp,
        target: impl FnOnce(&ExportModel) -> Vec<u8>,
        body: Body<'_, T>,
    ) -> NfsResult<T> {
        let (path, action, mut guard) = {
            let mut m = self.server.lock();
            let path = m
                .export(&self.host, &self.key)
                .map(target)
                .unwrap_or_default();
            if m.poisoned(self.id) {
                let cancelled = u64::from(m.cancelled(self.id));
                m.bump(&self.host, |s| {
                    *s.ops.entry(op).or_default() += 1;
                    s.ops_after_poison += 1;
                    s.ops_after_cancel += cancelled;
                });
                let e = NfsError::ConnectionLost("connection is poisoned".into());
                let rec = self.record(op, path, Some(e.clone()));
                m.record(rec);
                return Err(e);
            }
            let fired = m.begin(&Call {
                op,
                host: &self.host,
                export: Some(&self.key),
                path: &path,
                uid: Some(self.creds.uid),
            });
            m.bump(&self.host, |s| {
                s.in_flight += 1;
                s.max_in_flight = s.max_in_flight.max(s.in_flight);
            });
            let guard = InFlight {
                server: self.server.clone(),
                id: self.id,
                host: self.host.clone(),
                hung: fired.as_ref().is_some_and(Fired::hangs),
                done: false,
            };
            (path, fired, guard)
        };
        let result = match pre(action, op).await {
            Ok(shape) => {
                let mut m = self.server.lock();
                match m.export_mut(&self.host, &self.key) {
                    Some(e) => {
                        let mut caller = e.opts.caller(&self.creds);
                        caller.path_handles = self.path_handles;
                        caller.no_fsid = self.no_fsid;
                        body(e, &caller, shape)
                    }
                    None => Err(NfsError::StaleHandle),
                }
            }
            Err(e) => Err(e),
        };
        guard.done = true;
        drop(guard);
        let mut m = self.server.lock();
        if result.as_ref().is_err_and(NfsError::poisons_connection) {
            m.poison(self.id);
        }
        let rec = self.record(op, path, result.as_ref().err().cloned());
        m.record(rec);
        result
    }
}

fn target_of(fh: &NfsFh, paths: bool) -> impl FnOnce(&ExportModel) -> Vec<u8> + '_ {
    move |e| {
        if paths {
            return normalized(fh.as_bytes());
        }
        e.resolve(fh).map(|r| e.path(r)).unwrap_or_default()
    }
}

fn target_in<'a>(
    dir: &'a NfsFh,
    name: &'a [u8],
    paths: bool,
) -> impl FnOnce(&ExportModel) -> Vec<u8> + 'a {
    move |e| {
        if paths {
            return join(&normalized(dir.as_bytes()), name);
        }
        e.resolve(dir)
            .map(|r| join(&e.path(r), name))
            .unwrap_or_default()
    }
}

/// The components of a v4 path handle with `.` dropped and `..` applied, clamped at `/`.
fn components_of(path: &[u8]) -> Vec<&[u8]> {
    let mut out: Vec<&[u8]> = Vec::new();
    for c in path.split(|b| *b == b'/').filter(|c| !c.is_empty()) {
        match c {
            b"." => {}
            b".." => {
                out.pop();
            }
            name => out.push(name),
        }
    }
    out
}

fn normalized(path: &[u8]) -> Vec<u8> {
    let parts = components_of(path);
    if parts.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::new();
    for c in parts {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    out
}

fn denied() -> NfsError {
    NfsError::PermissionDenied
}

fn rejected(r: Rejection) -> NfsError {
    NfsError::Rejected(r)
}

fn not_regular() -> NfsError {
    NfsError::invalid_argument("not a regular file")
}

fn generated_entry() -> NfsError {
    rejected(Rejection::NotSupported(
        "generated entries are read-only".into(),
    ))
}

impl ExportModel {
    /// A handle as `c` presents it: a path is walked from the root as `c`, needing search
    /// permission on every directory it passes, as libnfs re-walks a v4 path per call.
    fn resolve_as(&self, fh: &NfsFh, c: &Caller) -> NfsResult<NodeRef> {
        if !c.path_handles {
            return self.resolve(fh);
        }
        let names = components_of(fh.as_bytes());
        let mut cur = self.root;
        for (i, name) in names.iter().enumerate() {
            self.allows(NodeRef::Node(cur), c, X)?;
            let next = self.child(cur, name).ok_or(NfsError::NotFound)?;
            if i + 1 == names.len() {
                return Ok(next);
            }
            match next {
                NodeRef::Node(id) if self.dir(id).is_some() => cur = id,
                _ => return Err(rejected(Rejection::NotDir)),
            }
        }
        Ok(NodeRef::Node(cur))
    }

    fn handle_as(&self, r: NodeRef, c: &Caller) -> NfsFh {
        if c.path_handles {
            NfsFh::new(self.path(r))
        } else {
            self.handle(r)
        }
    }

    fn writable(&self) -> NfsResult<()> {
        if self.opts.read_only {
            return Err(rejected(Rejection::ReadOnly));
        }
        Ok(())
    }

    fn allows(&self, r: NodeRef, c: &Caller, want: u32) -> NfsResult<()> {
        if permits(&self.meta(r), self.is_dir(r), c, want) {
            Ok(())
        } else {
            Err(denied())
        }
    }

    fn dir_of(&self, fh: &NfsFh, c: &Caller) -> NfsResult<u64> {
        match self.resolve_as(fh, c)? {
            NodeRef::Node(id) if self.dir(id).is_some() => Ok(id),
            _ => Err(rejected(Rejection::NotDir)),
        }
    }

    fn real(r: NodeRef) -> NfsResult<u64> {
        match r {
            NodeRef::Node(id) => Ok(id),
            NodeRef::Generated { .. } => Err(generated_entry()),
        }
    }

    fn parent_for_change(&self, dir: &NfsFh, c: &Caller) -> NfsResult<u64> {
        let id = self.dir_of(dir, c)?;
        self.writable()?;
        self.allows(NodeRef::Node(id), c, W | X)?;
        Ok(id)
    }

    fn entry(&self, r: NodeRef, c: &Caller) -> (NfsFh, NfsAttrs) {
        (self.handle_as(r, c), self.attrs_as(r, c))
    }

    fn make(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        kind: Kind,
        mode: u32,
        c: &Caller,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        let d = self.parent_for_change(dir, c)?;
        if self.child(d, name).is_some() {
            return Err(rejected(Rejection::Exists));
        }
        let (uid, gid) = match (&kind, self.opts.create_owner) {
            (Kind::File(_), Some(owner)) => owner,
            _ => (c.uid, c.gid),
        };
        let meta = super::Meta {
            mode: mode & 0o7777,
            uid,
            gid,
            mtime: now(),
        };
        let id = self.insert(d, name, kind, meta, None);
        Ok(self.entry(NodeRef::Node(id), c))
    }

    fn readdir(&self, dir: &NfsFh, cursor: Option<DirCursor>, c: &Caller) -> NfsResult<DirPage> {
        let id = self.dir_of(dir, c)?;
        self.allows(NodeRef::Node(id), c, R)?;
        let total = self.raw_len(id);
        let start = cursor.map_or(0, |c| usize::try_from(c.cookie).unwrap_or(usize::MAX));
        if start > total || cursor.is_some_and(|c| c.verifier != VERIFIER) {
            return Err(NfsError::BadCookie);
        }
        let n = self.opts.page_size.min(total - start);
        let mut page = DirPage::default();
        for (name, r) in self.raw_slice(id, start, n) {
            match validate_entry_name(&name) {
                NameCheck::Ok => page.entries.push(DirEntry {
                    name: FileName::from(name),
                    fh: self.handle_as(r, c),
                    attrs: self.attrs_as(r, c),
                }),
                NameCheck::DotOrDotDot => {}
                NameCheck::Unsafe => page.skipped += 1,
            }
        }
        let end = start + n;
        page.next = (end < total).then_some(DirCursor {
            cookie: end as u64,
            verifier: VERIFIER,
        });
        Ok(page)
    }

    fn lookup(&self, dir: &NfsFh, name: &[u8], c: &Caller) -> NfsResult<(NfsFh, NfsAttrs)> {
        let d = self.dir_of(dir, c)?;
        self.allows(NodeRef::Node(d), c, X)?;
        let r = match name {
            b"." => NodeRef::Node(d),
            b".." => NodeRef::Node(self.parent(d)),
            _ => self.child(d, name).ok_or(NfsError::NotFound)?,
        };
        let (fh, attrs) = self.entry(r, c);
        if c.path_handles && !matches!(name, b"." | b"..") {
            // The name asked for, also when it is another link to the same file.
            return Ok((NfsFh::new(join(dir.as_bytes(), name)), attrs));
        }
        Ok((fh, attrs))
    }

    fn access(&self, fh: &NfsFh, mask: u32, c: &Caller) -> NfsResult<u32> {
        let r = self.resolve_as(fh, c)?;
        let (meta, dir) = (self.meta(r), self.is_dir(r));
        let can = |want| permits(&meta, dir, c, want);
        let writable = can(W) && !self.opts.read_only;
        let mut granted = 0;
        if can(R) {
            granted |= ACCESS3_READ;
        }
        if dir && can(X) {
            granted |= ACCESS3_LOOKUP;
        }
        if !dir && can(X) {
            granted |= ACCESS3_EXECUTE;
        }
        if writable {
            granted |= ACCESS3_MODIFY | ACCESS3_EXTEND;
        }
        if writable && dir {
            granted |= ACCESS3_DELETE;
        }
        Ok(granted & mask)
    }

    fn read(
        &self,
        fh: &NfsFh,
        offset: u64,
        count: u32,
        c: &Caller,
        shape: Option<FaultAction>,
    ) -> NfsResult<ReadResult> {
        let r = self.resolve_as(fh, c)?;
        let data: &[u8] = match r {
            NodeRef::Node(id) => match &self.node(id).kind {
                Kind::File(d) => d,
                Kind::Dir(_) => return Err(rejected(Rejection::IsDir)),
                _ => return Err(not_regular()),
            },
            NodeRef::Generated { .. } => &[],
        };
        self.allows(r, c, R)?;
        let count = count.min(IO_LIMITS.read_max) as usize;
        match shape {
            Some(FaultAction::EmptyRead) => {
                return Ok(ReadResult {
                    data: Vec::new(),
                    eof: false,
                });
            }
            Some(FaultAction::ZeroEofWithSize) => {
                return Ok(ReadResult {
                    data: Vec::new(),
                    eof: true,
                });
            }
            _ => {}
        }
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let end = start.saturating_add(count).min(data.len());
        let mut out = data[start..end].to_vec();
        if matches!(shape, Some(FaultAction::EofNever)) {
            out.resize(count, 0);
            return Ok(ReadResult {
                data: out,
                eof: false,
            });
        }
        Ok(ReadResult {
            data: out,
            eof: end == data.len(),
        })
    }

    fn write(
        &mut self,
        fh: &NfsFh,
        offset: u64,
        data: &[u8],
        c: &Caller,
        shape: Option<FaultAction>,
    ) -> NfsResult<u32> {
        let r = self.resolve_as(fh, c)?;
        self.writable()?;
        let id = Self::real(r)?;
        match &self.node(id).kind {
            Kind::File(_) => {}
            Kind::Dir(_) => return Err(rejected(Rejection::IsDir)),
            _ => return Err(not_regular()),
        }
        self.allows(r, c, W)?;
        let n = match shape {
            Some(FaultAction::ZeroWrite) => return Ok(0),
            Some(FaultAction::OverReportWrite) => data.len(),
            Some(FaultAction::ShortWrite) => data.len().div_ceil(2),
            _ => data.len().min(IO_LIMITS.write_max as usize),
        };
        let end = offset.saturating_add(n as u64);
        if end > MAX_FILE {
            return Err(rejected(Rejection::TooLarge));
        }
        let (start, end) = (offset as usize, end as usize);
        let node = self.node_mut(id);
        if let Kind::File(content) = &mut node.kind {
            if content.len() < end {
                content.resize(end, 0);
            }
            content[start..end].copy_from_slice(&data[..n]);
        }
        node.meta.mtime = now();
        let reported = if matches!(shape, Some(FaultAction::OverReportWrite)) {
            n + 1
        } else {
            n
        };
        Ok(u32::try_from(reported).unwrap_or(u32::MAX))
    }

    fn create(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        mode: u32,
        how: CreateMode,
        c: &Caller,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        let d = self.parent_for_change(dir, c)?;
        let Some(existing) = self.child(d, name) else {
            return self.make(dir, name, Kind::File(Vec::new()), mode, c);
        };
        if how == CreateMode::Exclusive {
            return Err(rejected(Rejection::Exists));
        }
        let id = Self::real(existing)?;
        match self.node(id).kind {
            Kind::File(_) => {}
            Kind::Dir(_) => return Err(rejected(Rejection::IsDir)),
            _ => return Err(rejected(Rejection::Exists)),
        }
        self.allows(existing, c, W)?;
        let node = self.node_mut(id);
        node.kind = Kind::File(Vec::new());
        node.meta.mtime = now();
        Ok(self.entry(existing, c))
    }

    fn remove(&mut self, dir: &NfsFh, name: &[u8], want_dir: bool, c: &Caller) -> NfsResult<()> {
        let d = self.parent_for_change(dir, c)?;
        let id = Self::real(self.child(d, name).ok_or(NfsError::NotFound)?)?;
        match (self.dir(id), want_dir) {
            (Some(_), false) => return Err(rejected(Rejection::IsDir)),
            (None, true) => return Err(rejected(Rejection::NotDir)),
            (Some(_), true) if self.raw_len(id) > 0 => return Err(rejected(Rejection::NotEmpty)),
            _ => {}
        }
        self.unlink(d, name);
        Ok(())
    }

    fn setattr(&mut self, fh: &NfsFh, a: &SetAttrs, c: &Caller) -> NfsResult<()> {
        let r = self.resolve_as(fh, c)?;
        self.writable()?;
        let id = Self::real(r)?;
        let meta = self.meta(r);
        let owner = c.uid == 0 || c.uid == meta.uid;
        if (a.uid.is_some_and(|u| u != meta.uid) || a.gid.is_some_and(|g| g != meta.gid))
            && c.uid != 0
        {
            return Err(denied());
        }
        if a.mode.is_some() && !owner {
            return Err(denied());
        }
        if a.mtime.is_some() && !owner {
            self.allows(r, c, W)?;
        }
        if a.size.is_some() {
            match self.node(id).kind {
                Kind::File(_) => {}
                Kind::Dir(_) => return Err(rejected(Rejection::IsDir)),
                _ => return Err(not_regular()),
            }
            self.allows(r, c, W)?;
        }
        if a.size.is_some_and(|s| s > MAX_FILE) {
            return Err(rejected(Rejection::TooLarge));
        }
        let node = self.node_mut(id);
        if let Some(mode) = a.mode {
            node.meta.mode = mode & 0o7777;
        }
        if let Some(uid) = a.uid {
            node.meta.uid = uid;
        }
        if let Some(gid) = a.gid {
            node.meta.gid = gid;
        }
        if let (Some(size), Kind::File(content)) = (a.size, &mut node.kind) {
            content.resize(size as usize, 0);
        }
        if let Some(mtime) = a.mtime {
            node.meta.mtime = mtime;
        } else if a.size.is_some() {
            node.meta.mtime = now();
        }
        Ok(())
    }

    fn within(&self, mut dir: u64, ancestor: u64) -> bool {
        loop {
            if dir == ancestor {
                return true;
            }
            let parent = self.parent(dir);
            if parent == dir {
                return false;
            }
            dir = parent;
        }
    }

    fn rename(
        &mut self,
        from_dir: &NfsFh,
        from: &[u8],
        to_dir: &NfsFh,
        to: &[u8],
        c: &Caller,
    ) -> NfsResult<()> {
        let fd = self.parent_for_change(from_dir, c)?;
        let td = self.parent_for_change(to_dir, c)?;
        let src = Self::real(self.child(fd, from).ok_or(NfsError::NotFound)?)?;
        if self.node(src).fsid != self.node(td).fsid {
            return Err(rejected(Rejection::CrossDevice));
        }
        let src_dir = self.dir(src).is_some();
        if src_dir && self.within(td, src) {
            return Err(NfsError::invalid_argument(
                "cannot move a directory into itself",
            ));
        }
        if let Some(dest) = self.child(td, to) {
            let dest = Self::real(dest)?;
            if dest == src {
                // Two links to a file both stay; a directory only takes the new name.
                if !src_dir || (fd == td && from == to) {
                    return Ok(());
                }
            } else {
                match (self.dir(dest).is_some(), src_dir) {
                    (true, false) => return Err(rejected(Rejection::IsDir)),
                    (false, true) => return Err(rejected(Rejection::NotDir)),
                    (true, true) if self.raw_len(dest) > 0 => {
                        return Err(rejected(Rejection::NotEmpty));
                    }
                    _ => {}
                }
                self.unlink(td, to);
            }
        }
        if let Some(d) = self.dir_mut(fd) {
            d.entries.remove(from);
        }
        if let Some(d) = self.dir_mut(td) {
            d.entries.insert(to.to_vec(), src);
        }
        if let Some(d) = self.dir_mut(src) {
            d.parent = td;
        }
        let path = join(&self.node(td).path, to);
        self.repath(src, path);
        Ok(())
    }

    fn link(&mut self, target: &NfsFh, dir: &NfsFh, name: &[u8], c: &Caller) -> NfsResult<()> {
        let id = Self::real(self.resolve_as(target, c)?)?;
        let d = self.parent_for_change(dir, c)?;
        if self.dir(id).is_some() {
            return Err(rejected(Rejection::IsDir));
        }
        if self.node(id).fsid != self.node(d).fsid {
            return Err(rejected(Rejection::CrossDevice));
        }
        if self.child(d, name).is_some() {
            return Err(rejected(Rejection::Exists));
        }
        if let Some(entries) = self.dir_mut(d).map(|x| &mut x.entries) {
            entries.insert(name.to_vec(), id);
        }
        self.node_mut(id).links += 1;
        Ok(())
    }
}

#[async_trait::async_trait]
impl NfsOps for FakeOps {
    fn version(&self) -> NfsVersion {
        self.version
    }

    fn root_handle(&self) -> &NfsFh {
        &self.root
    }

    fn root_attrs(&self) -> Option<NfsAttrs> {
        Some(self.root_attrs.clone())
    }

    fn is_usable(&self) -> bool {
        !self.server.lock().poisoned(self.id)
    }

    fn dir_limits(&self) -> DirLimits {
        self.dir_limits
    }

    fn io_limits(&self) -> IoLimits {
        IO_LIMITS
    }

    fn source_privileged(&self) -> Option<bool> {
        self.privileged
    }

    fn set_auth(&mut self, creds: &AuthCreds) -> NfsResult<()> {
        self.creds = creds.clone();
        Ok(())
    }

    /// Resolves once no hung call of this connection is held by the server any more.
    fn into_closer(self: Box<Self>) -> Closer
    where
        Self: 'static,
    {
        let (server, id) = (self.server.clone(), self.id);
        let mut released = server.lock().subscribe_hangs();
        drop(self);
        Box::pin(async move {
            while server.lock().holds(id) {
                if released.changed().await.is_err() {
                    return;
                }
            }
        })
    }

    async fn ping(&mut self) -> NfsResult<()> {
        self.run(FaultOp::Ping, |_| b"/".to_vec(), Box::new(|_, _, _| Ok(())))
            .await
    }

    async fn readdir_page(&mut self, dir: &NfsFh, cursor: Option<DirCursor>) -> NfsResult<DirPage> {
        self.run(
            FaultOp::ReadDir,
            target_of(dir, self.path_handles),
            Box::new(move |e, c, _| e.readdir(dir, cursor, c)),
        )
        .await
    }

    async fn getattr(&mut self, fh: &NfsFh) -> NfsResult<NfsAttrs> {
        self.run(
            FaultOp::Getattr,
            target_of(fh, self.path_handles),
            Box::new(|e, c, _| Ok(e.attrs_as(e.resolve_as(fh, c)?, c))),
        )
        .await
    }

    async fn lookup(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, true)?;
        self.run(
            FaultOp::Lookup,
            target_in(dir, name, self.path_handles),
            Box::new(|e, c, _| e.lookup(dir, name, c)),
        )
        .await
    }

    async fn access(&mut self, fh: &NfsFh, mask: u32) -> NfsResult<u32> {
        self.run(
            FaultOp::Access,
            target_of(fh, self.path_handles),
            Box::new(move |e, c, _| e.access(fh, mask, c)),
        )
        .await
    }

    async fn read(&mut self, fh: &NfsFh, offset: u64, count: u32) -> NfsResult<ReadResult> {
        self.run(
            FaultOp::Read,
            target_of(fh, self.path_handles),
            Box::new(move |e, c, s| e.read(fh, offset, count, c, s)),
        )
        .await
    }

    async fn readlink(&mut self, link: &NfsFh) -> NfsResult<Vec<u8>> {
        self.run(
            FaultOp::Readlink,
            target_of(link, self.path_handles),
            Box::new(|e, c, _| match e.resolve_as(link, c)? {
                NodeRef::Node(id) => match &e.node(id).kind {
                    Kind::Symlink(t) => Ok(t.clone()),
                    _ => Err(NfsError::invalid_argument("not a symbolic link")),
                },
                NodeRef::Generated { .. } => Err(NfsError::invalid_argument("not a symbolic link")),
            }),
        )
        .await
    }

    async fn write(&mut self, fh: &NfsFh, offset: u64, data: &[u8]) -> NfsResult<u32> {
        self.run(
            FaultOp::Write,
            target_of(fh, self.path_handles),
            Box::new(move |e, c, s| e.write(fh, offset, data, c, s)),
        )
        .await
    }

    async fn create(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        mode: u32,
        how: CreateMode,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, false)?;
        self.run(
            FaultOp::Create,
            target_in(dir, name, self.path_handles),
            Box::new(move |e, c, _| e.create(dir, name, mode, how, c)),
        )
        .await
    }

    async fn mkdir(&mut self, dir: &NfsFh, name: &[u8], mode: u32) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, false)?;
        self.run(
            FaultOp::Mkdir,
            target_in(dir, name, self.path_handles),
            Box::new(move |e, c, _| e.make(dir, name, Kind::dir(0), mode, c)),
        )
        .await
    }

    async fn remove(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        validate_arg_name(name, false)?;
        self.run(
            FaultOp::Remove,
            target_in(dir, name, self.path_handles),
            Box::new(|e, c, _| e.remove(dir, name, false, c)),
        )
        .await
    }

    async fn rmdir(&mut self, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        validate_arg_name(name, false)?;
        self.run(
            FaultOp::Rmdir,
            target_in(dir, name, self.path_handles),
            Box::new(|e, c, _| e.remove(dir, name, true, c)),
        )
        .await
    }

    async fn setattr(&mut self, fh: &NfsFh, attrs: SetAttrs) -> NfsResult<()> {
        self.run(
            FaultOp::Setattr,
            target_of(fh, self.path_handles),
            Box::new(move |e, c, _| e.setattr(fh, &attrs, c)),
        )
        .await
    }

    async fn fsstat(&mut self, fh: &NfsFh) -> NfsResult<FsStat> {
        self.run(
            FaultOp::Fsstat,
            target_of(fh, self.path_handles),
            Box::new(|e, c, _| {
                e.resolve_as(fh, c)?;
                Ok(FsStat {
                    total_bytes: 1 << 40,
                    free_bytes: 1 << 39,
                    avail_bytes: 1 << 39,
                })
            }),
        )
        .await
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
        self.run(
            FaultOp::Rename,
            target_in(from_dir, from, self.path_handles),
            Box::new(|e, c, _| e.rename(from_dir, from, to_dir, to, c)),
        )
        .await
    }

    async fn link(&mut self, target: &NfsFh, dir: &NfsFh, name: &[u8]) -> NfsResult<()> {
        validate_arg_name(name, false)?;
        self.run(
            FaultOp::Link,
            target_in(dir, name, self.path_handles),
            Box::new(|e, c, _| e.link(target, dir, name, c)),
        )
        .await
    }

    async fn symlink(
        &mut self,
        dir: &NfsFh,
        name: &[u8],
        target: &[u8],
        mode: u32,
    ) -> NfsResult<(NfsFh, NfsAttrs)> {
        validate_arg_name(name, false)?;
        self.run(
            FaultOp::Symlink,
            target_in(dir, name, self.path_handles),
            Box::new(move |e, c, _| e.make(dir, name, Kind::Symlink(target.to_vec()), mode, c)),
        )
        .await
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
        self.run(
            FaultOp::Mknod,
            target_in(dir, name, self.path_handles),
            Box::new(move |e, c, _| e.make(dir, name, Kind::special(kind), mode, c)),
        )
        .await
    }
}
