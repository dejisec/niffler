//! An in-memory NFS server behind the real `NfsConnector`, `NfsOps` and `ServiceProbe`
//! traits, for tests. There is no wire layer: the model is shared state behind one lock that
//! is never held across an await.

mod fault;
mod model;
mod ops;
mod probe;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub use fault::{Fault, FaultAction, FaultOp};
use model::{ExportModel, HostModel, Model, export_key};

use super::auth::AuthCreds;
use super::connector::{ConnectorFactory, NfsConnector, ServiceProbe};
use super::error::NfsError;
use super::options::{ConnectOptions, PortCaps};
use super::portmap::RpcRegistry;
use super::types::{NfsAttrs, NfsVersion, NodeKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
}

impl Meta {
    const MTIME: u64 = 1_700_000_000;

    #[must_use]
    pub const fn dir(mode: u32) -> Self {
        Self {
            mode,
            uid: 0,
            gid: 0,
            mtime: Self::MTIME,
        }
    }

    #[must_use]
    pub const fn file(mode: u32) -> Self {
        Self::dir(mode)
    }

    #[must_use]
    pub const fn owner(self, uid: u32, gid: u32) -> Self {
        Self { uid, gid, ..self }
    }
}

/// Export squash option. `Root` (the default) maps uid 0 and gid 0 to the anonymous ids;
/// `All` maps every caller.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Squash {
    None,
    #[default]
    Root,
    All,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeStats {
    pub connects: u64,
    pub connects_by_version: BTreeMap<NfsVersion, u64>,
    /// Connections not yet closed. A connection whose hung call was cancelled stays live,
    /// as on v4 where the worker still holds it, until `release_hangs` frees the call.
    pub live: u64,
    pub max_live: u64,
    pub in_flight: u64,
    pub max_in_flight: u64,
    /// Every attempted operation, failed ones included.
    pub ops: BTreeMap<FaultOp, u64>,
    /// One per successful mount, mirroring v3's UMNT right after MNT.
    pub umounts: u64,
    pub ops_after_poison: u64,
    /// Operations issued on a connection after a caller dropped one of its calls.
    pub ops_after_cancel: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpRecord {
    pub host: String,
    pub export: String,
    pub op: FaultOp,
    /// Export-relative target path (`/` is the root); empty when unknown.
    pub path: Vec<u8>,
    /// The caller's AUTH_SYS uid, before squash.
    pub uid: u32,
    pub error: Option<NfsError>,
}

/// A successful mount, or a probe export-list call (then `export` is empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRecord {
    pub host: String,
    pub export: String,
    /// `None` for an export-list call.
    pub version: Option<NfsVersion>,
}

#[derive(Clone, Default)]
pub struct FakeServer(Arc<Mutex<Model>>);

impl FakeServer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Model> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Created on first use. Names resolve only inside the fake.
    pub fn host(&self, name_or_ip: &str) -> FakeHost {
        self.lock().hosts.entry(name_or_ip.to_owned()).or_default();
        FakeHost {
            server: self.clone(),
            name: name_or_ip.to_owned(),
        }
    }

    #[must_use]
    pub fn connector(&self, v: NfsVersion) -> Arc<dyn NfsConnector> {
        self.connector_with(v, default_options())
    }

    fn connector_with(&self, v: NfsVersion, opts: ConnectOptions) -> Arc<dyn NfsConnector> {
        Arc::new(ops::FakeConnector::new(self.clone(), v, opts))
    }

    #[must_use]
    pub fn probe(&self) -> Arc<dyn ServiceProbe> {
        Arc::new(probe::FakeProbe::new(self.clone()))
    }

    #[must_use]
    pub fn factory(&self) -> ConnectorFactory {
        self.factory_with(default_options(), None)
    }

    #[must_use]
    pub fn factory_with(
        &self,
        opts: ConnectOptions,
        forced: Option<NfsVersion>,
    ) -> ConnectorFactory {
        let server = self.clone();
        ConnectorFactory::from_parts(
            self.connector_with(NfsVersion::V3, opts.clone()),
            self.connector_with(NfsVersion::V4, opts.clone()),
            self.probe(),
            forced,
        )
        .with_rebuild(
            opts,
            Arc::new(move |opts, forced| Ok(server.factory_with(opts, forced))),
        )
    }

    /// How `PrivilegedPort::Auto` and `Always` resolve (default: no reserved ports).
    pub fn port_caps(&self, caps: PortCaps) {
        self.lock().port_caps = caps;
    }

    /// Rules are checked in insertion order and the first match fires.
    pub fn fault(&self, f: Fault) {
        self.lock().faults.push(fault::Rule::new(f));
    }

    pub fn clear_faults(&self) {
        self.lock().faults.clear();
    }

    /// Fails every hung call still awaited with `ConnectionLost` and lets the server drop
    /// the ones whose callers gave up, so their connections' closers resolve. Calls that
    /// hang later wait for the next release.
    pub fn release_hangs(&self) {
        self.lock().release_hangs();
    }

    /// Every open connection to `host` reports `is_usable() == false` and fails later
    /// calls, as v4 does past its idle limit.
    pub fn invalidate(&self, host: &str) {
        self.lock().invalidate(host);
    }

    #[must_use]
    pub fn stats(&self) -> FakeStats {
        self.lock().stats.clone()
    }

    #[must_use]
    pub fn host_stats(&self, host: &str) -> FakeStats {
        self.lock()
            .hosts
            .get(host)
            .map(|h| h.stats.clone())
            .unwrap_or_default()
    }

    /// The most recent operations, oldest first (at most `model::JOURNAL_CAP`).
    #[must_use]
    pub fn journal(&self) -> Vec<OpRecord> {
        self.lock().journal.iter().cloned().collect()
    }

    #[must_use]
    pub fn connects(&self) -> Vec<ConnectRecord> {
        self.lock().connects.clone()
    }

    /// `None` when absent or not a regular file.
    #[must_use]
    pub fn contents(&self, host: &str, export: &str, path: &[u8]) -> Option<Vec<u8>> {
        self.with_export(host, export, |e| e.contents(path))
    }

    #[must_use]
    pub fn attrs(&self, host: &str, export: &str, path: &[u8]) -> Option<NfsAttrs> {
        self.with_export(host, export, |e| e.walk(path).map(|r| e.attrs(r)))
    }

    #[must_use]
    pub fn exists(&self, host: &str, export: &str, path: &[u8]) -> bool {
        self.with_export(host, export, |e| e.walk(path).map(drop))
            .is_some()
    }

    /// Makes the server accept `bytes` as a handle for the node at `path`.
    pub fn register_handle(&self, host: &str, export: &str, bytes: &[u8], path: &[u8]) {
        self.host(host)
            .export(export)
            .edit(|e| e.forged.insert(bytes.to_vec(), path.to_vec()));
    }

    fn with_export<T>(
        &self,
        host: &str,
        export: &str,
        f: impl FnOnce(&ExportModel) -> Option<T>,
    ) -> Option<T> {
        let m = self.lock();
        f(m.hosts.get(host)?.export(&export_key(export))?)
    }
}

fn default_options() -> ConnectOptions {
    crate::config::NfsConfig::default().connect_options()
}

pub struct FakeHost {
    server: FakeServer,
    name: String,
}

impl FakeHost {
    /// The export at `path` (its `escape_bytes` form), created on first use with a 0755
    /// root owned by uid 0.
    pub fn export(&self, path: &str) -> FakeExport {
        let key = export_key(path);
        self.server.lock().ensure_export(&self.name, &key);
        FakeExport {
            server: self.server.clone(),
            host: self.name.clone(),
            key,
        }
    }

    fn edit(&self, f: impl FnOnce(&mut HostModel)) -> &Self {
        if let Some(h) = self.server.lock().hosts.get_mut(&self.name) {
            f(h);
        }
        self
    }

    /// Overrides what portmap answers, and with it the open ports (default: v3 and v4 on 2049,
    /// MOUNT on 20048).
    pub fn registry(&self, r: RpcRegistry) -> &Self {
        self.edit(|h| h.registry = Some(r))
    }

    /// Connects fail with `Connect { kind: HostUnreachable }`; probes see no open port.
    pub fn unreachable(&self) -> &Self {
        self.edit(|h| h.unreachable = true)
    }

    /// The NFS versions the host serves (default both).
    pub fn versions(&self, v: &[NfsVersion]) -> &Self {
        self.edit(|h| h.versions = v.to_vec())
    }

    pub fn connect_error(&self, v: NfsVersion, e: NfsError) -> &Self {
        self.edit(|h| {
            h.connect_errors.retain(|(ver, _)| *ver != v);
            h.connect_errors.push((v, e));
        })
    }

    /// NFSv4 connections use export-relative path handles (`/` is the root, `..` stops there)
    /// and every operation walks the path as its caller, needing search permission on each
    /// directory it passes, as libnfs does.
    pub fn v4_path_handles(&self) -> &Self {
        self.edit(|h| h.v4_path_handles = true)
    }

    /// NFSv4 attributes carry no fsid, as from libnfs before 6.
    pub fn v4_without_fsid(&self) -> &Self {
        self.edit(|h| h.v4_no_fsid = true)
    }
}

pub struct FakeExport {
    server: FakeServer,
    host: String,
    key: Vec<u8>,
}

impl FakeExport {
    fn edit<T>(&self, f: impl FnOnce(&mut ExportModel) -> T) -> &Self {
        let mut m = self.server.lock();
        let e = m
            .hosts
            .get_mut(&self.host)
            .and_then(|h| h.export_mut(&self.key))
            .expect("fake export exists while its builder lives");
        f(e);
        self
    }

    /// Creates the directory (and missing parents, 0755 root) or updates its `Meta`.
    pub fn dir(&self, path: &str, m: Meta) -> &Self {
        self.edit(|e| e.put_dir(path.as_bytes(), m, None))
    }

    /// Creates or replaces a regular file.
    pub fn file(&self, path: &str, data: &[u8], m: Meta) -> &Self {
        self.edit(|e| e.put_file(path.as_bytes(), data.to_vec(), m))
    }

    pub fn symlink(&self, path: &str, target: &[u8], m: Meta) -> &Self {
        self.edit(|e| e.put_symlink(path.as_bytes(), target.to_vec(), m))
    }

    pub fn special(&self, path: &str, kind: NodeKind, m: Meta) -> &Self {
        self.edit(|e| e.put_special(path.as_bytes(), kind, m))
    }

    /// A directory on its own filesystem; nodes created below it share `fsid`.
    pub fn mountpoint(&self, path: &str, fsid: u64, m: Meta) -> &Self {
        self.edit(|e| e.put_dir(path.as_bytes(), m, Some(fsid)))
    }

    /// A second name for the directory at `existing`: a server-side cycle when it is an
    /// ancestor.
    pub fn alias_dir(&self, path: &str, existing: &str) -> &Self {
        self.edit(|e| e.put_link(path.as_bytes(), existing.as_bytes()))
    }

    /// A directory of `count` empty 0644 files named `model::generated_name(i)`, produced on
    /// demand rather than stored.
    pub fn generated_dir(&self, path: &str, count: usize) -> &Self {
        self.edit(|e| e.put_generated(path.as_bytes(), count))
    }

    /// An empty file whose name is `name` exactly, unsafe bytes included.
    pub fn raw_name(&self, dir: &str, name: &[u8], m: Meta) -> &Self {
        self.edit(|e| e.put_raw(dir.as_bytes(), name, Vec::new(), m))
    }

    pub fn raw_file(&self, dir: &str, name: &[u8], data: &[u8], m: Meta) -> &Self {
        self.edit(|e| e.put_raw(dir.as_bytes(), name, data.to_vec(), m))
    }

    pub fn squash(&self, s: Squash) -> &Self {
        self.edit(|e| e.opts.squash = s)
    }

    /// The ids squashed callers get (default 65534:65534).
    pub fn anon(&self, uid: u32, gid: u32) -> &Self {
        self.edit(|e| e.opts.anon = (uid, gid))
    }

    pub fn read_only(&self) -> &Self {
        self.edit(|e| e.opts.read_only = true)
    }

    /// Mounts from an unprivileged source port are refused with `MountRefused`.
    pub fn secure_port(&self) -> &Self {
        self.edit(|e| e.opts.secure_port = true)
    }

    /// The groups the export list reports; mounts are not filtered by them.
    pub fn allowed_hosts(&self, h: &[&str]) -> &Self {
        self.edit(|e| e.opts.allowed_hosts = h.iter().map(|s| s.as_bytes().to_vec()).collect())
    }

    pub fn mount_error(&self, e: NfsError) -> &Self {
        self.edit(|x| x.opts.mount_error = Some(e))
    }

    /// Refuses the mount with `MountRefused` when `f` holds for the caller's credentials.
    /// `f` runs under the server's lock, so it must not call back into this `FakeServer`.
    pub fn deny_mount_if(&self, f: impl Fn(&AuthCreds) -> bool + Send + Sync + 'static) -> &Self {
        self.edit(|e| e.opts.deny_mount_if = Some(Arc::new(f)))
    }

    /// Files CREATE makes are owned by `uid:gid` whoever the caller is, e.g. `u32::MAX` for
    /// an NFSv4 owner string the client cannot parse.
    pub fn create_owner(&self, uid: u32, gid: u32) -> &Self {
        self.edit(|e| e.opts.create_owner = Some((uid, gid)))
    }

    /// Every owner but uid 0 is reported as `uid`, as by an NFSv4 client whose idmapper
    /// knows no names but `root`. Permission checks still use the real owners.
    pub fn report_owner(&self, uid: u32) -> &Self {
        self.edit(|e| e.opts.report_owner = Some(uid))
    }

    /// Raw entries per `readdir_page` (default 64).
    pub fn page_size(&self, n: usize) -> &Self {
        self.edit(|e| e.opts.page_size = n.max(1))
    }

    /// The root's fileid, e.g. that of the directory another export of the host walks
    /// through, so the two are one directory to the walker.
    pub fn root_fileid(&self, fileid: u64) -> &Self {
        self.edit(|e| e.set_root_fileid(fileid))
    }

    pub fn fsid(&self, fsid: u64) -> &Self {
        self.edit(|e| e.set_fsid(fsid))
    }

    /// Left out of the MOUNT export list, as an NFSv4 pseudo-root is.
    pub fn unlisted(&self) -> &Self {
        self.edit(|e| e.opts.unlisted = true)
    }
}
