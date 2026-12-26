use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use tokio::sync::watch;

use super::fault::{Call, FaultAction, Rule, take};
use super::{ConnectRecord, FakeStats, Meta, OpRecord, Squash};
use crate::nfs::auth::AuthCreds;
use crate::nfs::error::NfsError;
use crate::nfs::options::PortCaps;
use crate::nfs::portmap::{
    PROG_MOUNT, PROG_NFS, PROG_PORTMAP, Proto, RegistrySource, RpcMapping, RpcRegistry,
};
use crate::nfs::types::{
    NfsAttrs, NfsFh, NfsFileType, NfsVersion, NodeKind, RpcServices, unescape,
};

pub(super) const JOURNAL_CAP: usize = 100_000;
const DEFAULT_PAGE_SIZE: usize = 64;
/// Fileids of different exports never collide: each export owns a range this wide.
const EXPORT_SPAN: u64 = 1 << 40;
const DIR_SIZE: u64 = 4096;
pub(super) const NFS_PORT: u16 = 2049;
pub(super) const MOUNT_PORT: u16 = 20048;
pub(super) const PORTMAP_PORT: u16 = 111;

pub(super) const R: u32 = 4;
pub(super) const W: u32 = 2;
pub(super) const X: u32 = 1;

/// Exports are keyed by their raw bytes: the `escape_bytes` form decoded, or the text itself
/// when it does not decode.
pub(super) fn export_key(path: &str) -> Vec<u8> {
    unescape(path).unwrap_or_else(|_| path.as_bytes().to_vec())
}

#[must_use]
pub(super) fn generated_name(i: usize) -> Vec<u8> {
    format!("f{i:07}").into_bytes()
}

fn parse_generated(name: &[u8]) -> Option<usize> {
    let i = std::str::from_utf8(name.strip_prefix(b"f")?)
        .ok()?
        .parse()
        .ok()?;
    (generated_name(i) == name).then_some(i)
}

pub(super) fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = dir.to_vec();
    if p.last() != Some(&b'/') {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

pub(super) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) struct Model {
    pub hosts: BTreeMap<String, HostModel>,
    pub faults: Vec<Rule>,
    pub port_caps: PortCaps,
    pub stats: FakeStats,
    pub journal: VecDeque<OpRecord>,
    pub connects: Vec<ConnectRecord>,
    conns: HashMap<u64, Conn>,
    next_conn: u64,
    exports_made: u64,
    /// Bumped by `release_hangs`; every hung call waits for the next change.
    hangs: watch::Sender<u64>,
}

#[derive(Default)]
struct Conn {
    host: String,
    poisoned: bool,
    cancelled: bool,
    /// Hung calls whose futures were dropped; the server side still holds them.
    zombies: u64,
    closed: bool,
}

/// A fired rule's action; a `Hang` carries the signal that releases it.
pub(super) struct Fired {
    pub action: FaultAction,
    pub release: Option<watch::Receiver<u64>>,
}

impl Fired {
    pub(super) const fn hangs(&self) -> bool {
        matches!(self.action, FaultAction::Hang)
    }
}

impl Default for Model {
    fn default() -> Self {
        Self {
            hosts: BTreeMap::new(),
            faults: Vec::new(),
            port_caps: PortCaps {
                root: false,
                linux: false,
                reserved_bindable: false,
            },
            stats: FakeStats::default(),
            journal: VecDeque::new(),
            connects: Vec::new(),
            conns: HashMap::new(),
            next_conn: 0,
            exports_made: 0,
            hangs: watch::Sender::new(0),
        }
    }
}

impl Model {
    pub(super) fn ensure_export(&mut self, host: &str, key: &[u8]) {
        let seq = self.exports_made + 1;
        let Some(h) = self.hosts.get_mut(host) else {
            return;
        };
        if h.export(key).is_none() {
            h.exports
                .push(ExportModel::new(key.to_vec(), seq, seq * EXPORT_SPAN));
            self.exports_made = seq;
        }
    }

    pub(super) fn export(&self, host: &str, key: &[u8]) -> Option<&ExportModel> {
        self.hosts.get(host)?.export(key)
    }

    pub(super) fn export_mut(&mut self, host: &str, key: &[u8]) -> Option<&mut ExportModel> {
        self.hosts.get_mut(host)?.export_mut(key)
    }

    pub(super) fn bump(&mut self, host: &str, f: impl Fn(&mut FakeStats)) {
        f(&mut self.stats);
        if let Some(h) = self.hosts.get_mut(host) {
            f(&mut h.stats);
        }
    }

    /// Counts the call and returns the first rule that fires.
    pub(super) fn begin(&mut self, call: &Call<'_>) -> Option<Fired> {
        let op = call.op;
        self.bump(call.host, |s| *s.ops.entry(op).or_default() += 1);
        let action = take(&mut self.faults, call)?;
        let release = matches!(action, FaultAction::Hang).then(|| self.hangs.subscribe());
        Some(Fired { action, release })
    }

    pub(super) fn record(&mut self, rec: OpRecord) {
        if self.journal.len() >= JOURNAL_CAP {
            self.journal.pop_front();
        }
        self.journal.push_back(rec);
    }

    pub(super) fn open_conn(&mut self, host: &str) -> u64 {
        self.next_conn += 1;
        self.conns.insert(
            self.next_conn,
            Conn {
                host: host.to_owned(),
                ..Conn::default()
            },
        );
        self.next_conn
    }

    /// The connection stays live while the server still holds a hung call of it.
    pub(super) fn close_conn(&mut self, id: u64) {
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        c.closed = true;
        if c.zombies == 0 {
            self.retire(id);
        }
    }

    fn retire(&mut self, id: u64) {
        if let Some(c) = self.conns.remove(&id) {
            self.bump(&c.host, |s| s.live = s.live.saturating_sub(1));
        }
    }

    /// Whether the connection still counts as live.
    pub(super) fn holds(&self, id: u64) -> bool {
        self.conns.contains_key(&id)
    }

    pub(super) fn poisoned(&self, id: u64) -> bool {
        self.conns.get(&id).is_none_or(|c| c.poisoned)
    }

    pub(super) fn cancelled(&self, id: u64) -> bool {
        self.conns.get(&id).is_some_and(|c| c.cancelled)
    }

    pub(super) fn poison(&mut self, id: u64) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.poisoned = true;
        }
    }

    /// The caller dropped a call before it completed; a hung one stays on the server.
    pub(super) fn cancel(&mut self, id: u64, hung: bool) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.poisoned = true;
            c.cancelled = true;
            c.zombies += u64::from(hung);
        }
    }

    pub(super) fn subscribe_hangs(&self) -> watch::Receiver<u64> {
        self.hangs.subscribe()
    }

    pub(super) fn release_hangs(&mut self) {
        self.hangs.send_modify(|n| *n += 1);
        let held: Vec<u64> = self
            .conns
            .iter_mut()
            .filter(|(_, c)| c.zombies > 0)
            .map(|(id, c)| {
                c.zombies = 0;
                *id
            })
            .collect();
        for id in held {
            if self.conns.get(&id).is_some_and(|c| c.closed) {
                self.retire(id);
            }
        }
    }

    pub(super) fn invalidate(&mut self, host: &str) {
        for c in self
            .conns
            .values_mut()
            .filter(|c| c.host == host && !c.closed)
        {
            c.poisoned = true;
        }
    }
}

pub(super) struct HostModel {
    pub exports: Vec<ExportModel>,
    pub registry: Option<RpcRegistry>,
    pub unreachable: bool,
    pub versions: Vec<NfsVersion>,
    pub connect_errors: Vec<(NfsVersion, NfsError)>,
    pub v4_path_handles: bool,
    pub v4_no_fsid: bool,
    pub stats: FakeStats,
}

impl Default for HostModel {
    fn default() -> Self {
        Self {
            exports: Vec::new(),
            registry: None,
            unreachable: false,
            versions: vec![NfsVersion::V3, NfsVersion::V4],
            connect_errors: Vec::new(),
            v4_path_handles: false,
            v4_no_fsid: false,
            stats: FakeStats::default(),
        }
    }
}

impl HostModel {
    pub(super) fn export(&self, key: &[u8]) -> Option<&ExportModel> {
        self.exports.iter().find(|e| e.key == key)
    }

    pub(super) fn export_mut(&mut self, key: &[u8]) -> Option<&mut ExportModel> {
        self.exports.iter_mut().find(|e| e.key == key)
    }

    pub(super) fn services(&self) -> RpcServices {
        self.registry
            .as_ref()
            .map_or_else(|| self.default_services(), services_of)
    }

    fn default_services(&self) -> RpcServices {
        RpcServices {
            portmap: true,
            nfs_versions: self
                .versions
                .iter()
                .map(|v| match v {
                    NfsVersion::V3 => 3,
                    NfsVersion::V4 => 4,
                })
                .collect(),
            nfs_port: Some(NFS_PORT),
            mount_port: self
                .versions
                .contains(&NfsVersion::V3)
                .then_some(MOUNT_PORT),
        }
    }

    pub(super) fn registry(&self) -> RpcRegistry {
        if let Some(r) = &self.registry {
            return r.clone();
        }
        let s = self.default_services();
        let tcp = |prog, vers, port| RpcMapping {
            prog,
            vers,
            proto: Proto::Tcp,
            port,
        };
        let mut mappings = vec![tcp(PROG_PORTMAP, 2, PORTMAP_PORT)];
        if let Some(port) = s.nfs_port {
            mappings.extend(
                s.nfs_versions
                    .iter()
                    .map(|&v| tcp(PROG_NFS, v.into(), port)),
            );
        }
        mappings.extend(s.mount_port.map(|port| tcp(PROG_MOUNT, 3, port)));
        RpcRegistry {
            mappings,
            source: RegistrySource::Dump,
        }
    }

    pub(super) fn port_open(&self, port: u16) -> bool {
        let s = self.services();
        port == PORTMAP_PORT || s.nfs_port == Some(port) || s.mount_port == Some(port)
    }
}

/// What GETPORT would answer for a host with this registry.
fn services_of(r: &RpcRegistry) -> RpcServices {
    let nfs = |v: u8| r.port(PROG_NFS, v.into(), Proto::Tcp);
    RpcServices {
        portmap: true,
        nfs_versions: [3, 4].into_iter().filter(|&v| nfs(v).is_some()).collect(),
        nfs_port: nfs(3).or_else(|| nfs(4)),
        mount_port: r.mount_v3_tcp(),
    }
}

pub(super) type MountFilter = Arc<dyn Fn(&AuthCreds) -> bool + Send + Sync>;

pub(super) struct ExportOpts {
    pub squash: Squash,
    pub anon: (u32, u32),
    pub read_only: bool,
    pub secure_port: bool,
    pub allowed_hosts: Vec<Vec<u8>>,
    pub mount_error: Option<NfsError>,
    pub deny_mount_if: Option<MountFilter>,
    pub page_size: usize,
    pub create_owner: Option<(u32, u32)>,
    pub report_owner: Option<u32>,
    pub unlisted: bool,
}

impl Default for ExportOpts {
    fn default() -> Self {
        Self {
            squash: Squash::Root,
            anon: (65534, 65534),
            read_only: false,
            secure_port: false,
            allowed_hosts: Vec::new(),
            mount_error: None,
            deny_mount_if: None,
            page_size: DEFAULT_PAGE_SIZE,
            create_owner: None,
            report_owner: None,
            unlisted: false,
        }
    }
}

/// The identity DAC checks use: the caller's credentials after squash.
pub(super) struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub gids: Vec<u32>,
    /// Handles are export-relative paths, walked as this caller (v4 path-handle mode).
    pub path_handles: bool,
    /// Attributes carry no fsid (v4 without fsid mode).
    pub no_fsid: bool,
}

impl ExportOpts {
    pub(super) fn caller(&self, creds: &AuthCreds) -> Caller {
        let (anon_uid, anon_gid) = self.anon;
        match self.squash {
            Squash::None => Caller {
                uid: creds.uid,
                gid: creds.gid,
                gids: creds.wire_gids().to_vec(),
                path_handles: false,
                no_fsid: false,
            },
            Squash::Root => {
                let g = |g: u32| if g == 0 { anon_gid } else { g };
                Caller {
                    uid: if creds.uid == 0 { anon_uid } else { creds.uid },
                    gid: g(creds.gid),
                    gids: creds.wire_gids().iter().map(|x| g(*x)).collect(),
                    path_handles: false,
                    no_fsid: false,
                }
            }
            Squash::All => Caller {
                uid: anon_uid,
                gid: anon_gid,
                gids: vec![anon_gid],
                path_handles: false,
                no_fsid: false,
            },
        }
    }
}

/// Unix DAC on the permission bits. uid 0 bypasses everything but execute on a file with no
/// execute bit.
pub(super) fn permits(meta: &Meta, is_dir: bool, c: &Caller, want: u32) -> bool {
    if c.uid == 0 {
        return want & X == 0 || is_dir || meta.mode & 0o111 != 0;
    }
    let shift = if c.uid == meta.uid {
        6
    } else if c.gid == meta.gid || c.gids.contains(&meta.gid) {
        3
    } else {
        0
    };
    (meta.mode >> shift) & want == want
}

pub(super) enum Kind {
    File(Vec<u8>),
    Dir(Dir),
    Symlink(Vec<u8>),
    Special(NfsFileType),
}

impl Kind {
    fn file_type(&self) -> NfsFileType {
        match self {
            Self::File(_) => NfsFileType::Regular,
            Self::Dir(_) => NfsFileType::Directory,
            Self::Symlink(_) => NfsFileType::Symlink,
            Self::Special(t) => *t,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Self::File(d) | Self::Symlink(d) => d.len() as u64,
            Self::Dir(_) => DIR_SIZE,
            Self::Special(_) => 0,
        }
    }

    pub(super) fn dir(parent: u64) -> Self {
        Self::Dir(Dir {
            entries: BTreeMap::new(),
            parent,
            generated: 0,
        })
    }

    pub(super) const fn special(kind: NodeKind) -> Self {
        Self::Special(match kind {
            NodeKind::Block => NfsFileType::Block,
            NodeKind::Char => NfsFileType::Char,
            NodeKind::Fifo => NfsFileType::Fifo,
            NodeKind::Socket => NfsFileType::Socket,
        })
    }
}

pub(super) struct Dir {
    pub entries: BTreeMap<Vec<u8>, u64>,
    /// The directory it was created in; the root is its own parent.
    pub parent: u64,
    /// Lazily generated entries listed before `entries`.
    pub generated: usize,
}

pub(super) struct Node {
    pub fsid: u64,
    pub generation: u32,
    pub meta: Meta,
    pub kind: Kind,
    pub links: u32,
    /// The path of the name it was created under.
    pub path: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NodeRef {
    Node(u64),
    Generated { dir: u64, index: usize },
}

struct GeneratedRange {
    base: u64,
    count: usize,
    dir: u64,
}

pub(super) struct ExportModel {
    pub key: Vec<u8>,
    pub root: u64,
    pub nodes: HashMap<u64, Node>,
    pub forged: HashMap<Vec<u8>, Vec<u8>>,
    pub opts: ExportOpts,
    generated: Vec<GeneratedRange>,
    free: Vec<(u64, u32)>,
    next_fileid: u64,
}

impl ExportModel {
    fn new(key: Vec<u8>, fsid: u64, base: u64) -> Self {
        let root = base + 1;
        let node = Node {
            fsid,
            generation: 0,
            meta: Meta::dir(0o755),
            kind: Kind::dir(root),
            links: 1,
            path: b"/".to_vec(),
        };
        Self {
            key,
            root,
            nodes: HashMap::from([(root, node)]),
            forged: HashMap::new(),
            opts: ExportOpts::default(),
            generated: Vec::new(),
            free: Vec::new(),
            next_fileid: root + 1,
        }
    }

    pub(super) fn root_ref(&self) -> NodeRef {
        NodeRef::Node(self.root)
    }

    pub(super) fn node(&self, id: u64) -> &Node {
        &self.nodes[&id]
    }

    pub(super) fn node_mut(&mut self, id: u64) -> &mut Node {
        self.nodes
            .get_mut(&id)
            .expect("node refs are resolved under the same lock")
    }

    pub(super) fn dir(&self, id: u64) -> Option<&Dir> {
        match &self.nodes.get(&id)?.kind {
            Kind::Dir(d) => Some(d),
            _ => None,
        }
    }

    pub(super) fn dir_mut(&mut self, id: u64) -> Option<&mut Dir> {
        match &mut self.nodes.get_mut(&id)?.kind {
            Kind::Dir(d) => Some(d),
            _ => None,
        }
    }

    fn fsid(&self, r: NodeRef) -> u64 {
        match r {
            NodeRef::Node(id) | NodeRef::Generated { dir: id, .. } => self.node(id).fsid,
        }
    }

    pub(super) fn meta(&self, r: NodeRef) -> Meta {
        match r {
            NodeRef::Node(id) => self.node(id).meta,
            NodeRef::Generated { .. } => Meta::file(0o644),
        }
    }

    pub(super) fn is_dir(&self, r: NodeRef) -> bool {
        matches!(r, NodeRef::Node(id) if self.dir(id).is_some())
    }

    pub(super) fn fileid(&self, r: NodeRef) -> u64 {
        match r {
            NodeRef::Node(id) => id,
            NodeRef::Generated { dir, index } => self
                .generated
                .iter()
                .find(|g| g.dir == dir)
                .map_or(0, |g| g.base + index as u64),
        }
    }

    pub(super) fn attrs_as(&self, r: NodeRef, c: &Caller) -> NfsAttrs {
        let mut attrs = self.attrs(r);
        if c.no_fsid {
            attrs.fsid = None;
        }
        attrs
    }

    pub(super) fn attrs(&self, r: NodeRef) -> NfsAttrs {
        let meta = self.meta(r);
        let (file_type, size) = match r {
            NodeRef::Node(id) => {
                let k = &self.node(id).kind;
                (k.file_type(), k.size())
            }
            NodeRef::Generated { .. } => (NfsFileType::Regular, 0),
        };
        NfsAttrs {
            file_type,
            size,
            mode: meta.mode & 0o7777,
            uid: match self.opts.report_owner {
                Some(uid) if meta.uid != 0 => uid,
                _ => meta.uid,
            },
            gid: meta.gid,
            mtime: meta.mtime,
            fileid: self.fileid(r),
            fsid: Some(self.fsid(r)),
        }
    }

    /// fsid ‖ fileid ‖ generation, big-endian: 20 bytes.
    pub(super) fn handle(&self, r: NodeRef) -> NfsFh {
        let generation = match r {
            NodeRef::Node(id) => self.node(id).generation,
            NodeRef::Generated { .. } => 0,
        };
        let mut b = Vec::with_capacity(20);
        b.extend_from_slice(&self.fsid(r).to_be_bytes());
        b.extend_from_slice(&self.fileid(r).to_be_bytes());
        b.extend_from_slice(&generation.to_be_bytes());
        NfsFh::new(b)
    }

    pub(super) fn path(&self, r: NodeRef) -> Vec<u8> {
        match r {
            NodeRef::Node(id) => self.node(id).path.clone(),
            NodeRef::Generated { dir, index } => join(&self.node(dir).path, &generated_name(index)),
        }
    }

    pub(super) fn resolve(&self, fh: &NfsFh) -> Result<NodeRef, NfsError> {
        if let Some(path) = self.forged.get(fh.as_bytes()) {
            return self.walk(path).ok_or(NfsError::StaleHandle);
        }
        let (fsid, fileid, generation) = decode(fh.as_bytes()).ok_or(NfsError::StaleHandle)?;
        if let Some(n) = self.nodes.get(&fileid) {
            return (n.fsid == fsid && n.generation == generation)
                .then_some(NodeRef::Node(fileid))
                .ok_or(NfsError::StaleHandle);
        }
        self.generated
            .iter()
            .find(|g| (g.base..g.base + g.count as u64).contains(&fileid))
            .filter(|g| generation == 0 && self.nodes.get(&g.dir).is_some_and(|d| d.fsid == fsid))
            .and_then(|g| {
                let index = usize::try_from(fileid - g.base).ok()?;
                (index < self.dir(g.dir)?.generated)
                    .then_some(NodeRef::Generated { dir: g.dir, index })
            })
            .ok_or(NfsError::StaleHandle)
    }

    pub(super) fn child(&self, dir: u64, name: &[u8]) -> Option<NodeRef> {
        let d = self.dir(dir)?;
        if let Some(id) = d.entries.get(name) {
            return Some(NodeRef::Node(*id));
        }
        parse_generated(name)
            .filter(|i| *i < d.generated)
            .map(|index| NodeRef::Generated { dir, index })
    }

    /// The creation parent while it still lists `dir`; the root once an aliased directory has
    /// outlived it (its fileid may have been reused).
    pub(super) fn parent(&self, dir: u64) -> u64 {
        self.dir(dir)
            .map(|d| d.parent)
            .filter(|p| {
                *p == dir
                    || self
                        .dir(*p)
                        .is_some_and(|pd| pd.entries.values().any(|c| *c == dir))
            })
            .unwrap_or(self.root)
    }

    /// The node at an export-relative path, with no permission checks.
    pub(super) fn walk(&self, path: &[u8]) -> Option<NodeRef> {
        let mut cur = self.root;
        let mut parts = components(path).peekable();
        while let Some(name) = parts.next() {
            let next = if name == b".." {
                NodeRef::Node(self.parent(cur))
            } else {
                self.child(cur, name)?
            };
            match next {
                NodeRef::Node(id) => cur = id,
                g @ NodeRef::Generated { .. } => return parts.peek().is_none().then_some(g),
            }
        }
        Some(NodeRef::Node(cur))
    }

    pub(super) fn raw_len(&self, dir: u64) -> usize {
        self.dir(dir)
            .map_or(0, |d| d.generated.saturating_add(d.entries.len()))
    }

    /// Raw entries `start..start + n` of a directory: generated ones first, then by name.
    pub(super) fn raw_slice(&self, dir: u64, start: usize, n: usize) -> Vec<(Vec<u8>, NodeRef)> {
        let Some(d) = self.dir(dir) else {
            return Vec::new();
        };
        let mut out: Vec<_> = (start..d.generated.min(start.saturating_add(n)))
            .map(|index| (generated_name(index), NodeRef::Generated { dir, index }))
            .collect();
        let rest = n - out.len();
        out.extend(
            d.entries
                .iter()
                .skip(start.saturating_sub(d.generated))
                .take(rest)
                .map(|(name, id)| (name.clone(), NodeRef::Node(*id))),
        );
        out
    }

    fn alloc(&mut self) -> (u64, u32) {
        self.free.pop().unwrap_or_else(|| {
            self.next_fileid += 1;
            (self.next_fileid - 1, 0)
        })
    }

    /// The node inherits the fsid of `dir` unless `fsid` is given.
    pub(super) fn insert(
        &mut self,
        dir: u64,
        name: &[u8],
        kind: Kind,
        meta: Meta,
        fsid: Option<u64>,
    ) -> u64 {
        let (id, generation) = self.alloc();
        let parent = self.node(dir);
        let node = Node {
            fsid: fsid.unwrap_or(parent.fsid),
            generation,
            meta,
            kind: match kind {
                Kind::Dir(_) => Kind::dir(dir),
                k => k,
            },
            links: 1,
            path: join(&parent.path, name),
        };
        self.nodes.insert(id, node);
        if let Some(d) = self.dir_mut(dir) {
            d.entries.insert(name.to_vec(), id);
        }
        id
    }

    /// Removes the name; the node goes when its last name does, and its fileid comes back
    /// with the next generation so old handles are stale.
    pub(super) fn unlink(&mut self, dir: u64, name: &[u8]) {
        let Some(id) = self.dir_mut(dir).and_then(|d| d.entries.remove(name)) else {
            return;
        };
        let n = self.node_mut(id);
        n.links = n.links.saturating_sub(1);
        if n.links == 0 {
            let generation = n.generation.wrapping_add(1);
            self.nodes.remove(&id);
            self.free.push((id, generation));
        }
    }

    /// Moves the recorded path of `id` and of the subtree created under it.
    pub(super) fn repath(&mut self, id: u64, path: Vec<u8>) {
        let old = std::mem::replace(&mut self.node_mut(id).path, path.clone());
        let children: Vec<(Vec<u8>, u64)> = self
            .dir(id)
            .map(|d| d.entries.iter().map(|(n, c)| (n.clone(), *c)).collect())
            .unwrap_or_default();
        for (name, child) in children {
            if self.node(child).path == join(&old, &name) {
                self.repath(child, join(&path, &name));
            }
        }
    }

    pub(super) fn contents(&self, path: &[u8]) -> Option<Vec<u8>> {
        match self.walk(path)? {
            NodeRef::Node(id) => match &self.node(id).kind {
                Kind::File(d) => Some(d.clone()),
                _ => None,
            },
            NodeRef::Generated { .. } => Some(Vec::new()),
        }
    }

    fn ensure_dir(&mut self, path: &[u8]) -> u64 {
        let mut cur = self.root;
        for name in components(path) {
            cur = match self.child(cur, name) {
                Some(NodeRef::Node(id)) if self.dir(id).is_some() => id,
                None => self.insert(cur, name, Kind::dir(cur), Meta::dir(0o755), None),
                Some(_) => panic!("fake: {} is not a directory", String::from_utf8_lossy(path)),
            };
        }
        cur
    }

    fn split(&mut self, path: &[u8]) -> (u64, Vec<u8>) {
        let parts: Vec<&[u8]> = components(path).collect();
        let Some((name, parents)) = parts.split_last() else {
            panic!("fake: the export root cannot be replaced");
        };
        (self.ensure_dir(&parents.join(&b'/')), name.to_vec())
    }

    pub(super) fn put_dir(&mut self, path: &[u8], m: Meta, fsid: Option<u64>) {
        if components(path).next().is_none() {
            self.node_mut(self.root).meta = m;
            if let Some(fsid) = fsid {
                self.set_fsid(fsid);
            }
            return;
        }
        let (dir, name) = self.split(path);
        match self.child(dir, &name) {
            Some(NodeRef::Node(id)) if self.dir(id).is_some() => {
                let n = self.node_mut(id);
                n.meta = m;
                if let Some(fsid) = fsid {
                    n.fsid = fsid;
                }
            }
            None => {
                self.insert(dir, &name, Kind::dir(dir), m, fsid);
            }
            Some(_) => panic!(
                "fake: {} exists and is not a directory",
                String::from_utf8_lossy(path)
            ),
        }
    }

    fn put_leaf(&mut self, path: &[u8], kind: Kind, m: Meta) {
        let (dir, name) = self.split(path);
        match self.child(dir, &name) {
            Some(NodeRef::Node(id)) if self.dir(id).is_none() => {
                let n = self.node_mut(id);
                n.kind = kind;
                n.meta = m;
            }
            None => {
                self.insert(dir, &name, kind, m, None);
            }
            Some(_) => panic!("fake: cannot replace {}", String::from_utf8_lossy(path)),
        }
    }

    pub(super) fn put_file(&mut self, path: &[u8], data: Vec<u8>, m: Meta) {
        self.put_leaf(path, Kind::File(data), m);
    }

    pub(super) fn put_symlink(&mut self, path: &[u8], target: Vec<u8>, m: Meta) {
        self.put_leaf(path, Kind::Symlink(target), m);
    }

    pub(super) fn put_special(&mut self, path: &[u8], kind: NodeKind, m: Meta) {
        self.put_leaf(path, Kind::special(kind), m);
    }

    pub(super) fn put_link(&mut self, path: &[u8], existing: &[u8]) {
        let Some(NodeRef::Node(id)) = self.walk(existing) else {
            panic!("fake: no node at {}", String::from_utf8_lossy(existing));
        };
        let (dir, name) = self.split(path);
        assert!(
            self.child(dir, &name).is_none(),
            "fake: {} exists",
            String::from_utf8_lossy(path)
        );
        if let Some(d) = self.dir_mut(dir) {
            d.entries.insert(name, id);
        }
        self.node_mut(id).links += 1;
    }

    pub(super) fn put_generated(&mut self, path: &[u8], count: usize) {
        self.put_dir(path, Meta::dir(0o755), None);
        let Some(NodeRef::Node(dir)) = self.walk(path) else {
            unreachable!("put_dir created it");
        };
        let base = self.next_fileid;
        self.next_fileid += count as u64;
        self.generated.retain(|g| g.dir != dir);
        self.generated.push(GeneratedRange { base, count, dir });
        if let Some(d) = self.dir_mut(dir) {
            d.generated = count;
        }
    }

    pub(super) fn put_raw(&mut self, dir: &[u8], name: &[u8], data: Vec<u8>, m: Meta) {
        let dir = self.ensure_dir(dir);
        if let Some(NodeRef::Node(_)) = self.child(dir, name) {
            self.unlink(dir, name);
        }
        self.insert(dir, name, Kind::File(data), m, None);
    }

    /// Renumbers the root, so another export's directory can share its identity.
    pub(super) fn set_root_fileid(&mut self, fileid: u64) {
        let old = self.root;
        assert!(
            old == fileid || !self.nodes.contains_key(&fileid),
            "fileid {fileid} is taken"
        );
        let Some(node) = self.nodes.remove(&old) else {
            return;
        };
        self.nodes.insert(fileid, node);
        self.root = fileid;
        for n in self.nodes.values_mut() {
            if let Kind::Dir(d) = &mut n.kind {
                if d.parent == old {
                    d.parent = fileid;
                }
                for id in d.entries.values_mut().filter(|id| **id == old) {
                    *id = fileid;
                }
            }
        }
        for g in self.generated.iter_mut().filter(|g| g.dir == old) {
            g.dir = fileid;
        }
    }

    pub(super) fn set_fsid(&mut self, fsid: u64) {
        let old = self.node(self.root).fsid;
        for n in self.nodes.values_mut().filter(|n| n.fsid == old) {
            n.fsid = fsid;
        }
    }
}

fn components(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.split(|b| *b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
}

fn decode(b: &[u8]) -> Option<(u64, u64, u32)> {
    let (fsid, rest) = b.split_first_chunk::<8>()?;
    let (fileid, rest) = rest.split_first_chunk::<8>()?;
    let generation: [u8; 4] = rest.try_into().ok()?;
    Some((
        u64::from_be_bytes(*fsid),
        u64::from_be_bytes(*fileid),
        u32::from_be_bytes(generation),
    ))
}
