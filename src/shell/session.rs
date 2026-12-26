//! The live session: target host, mount, identity and cwd. Every transition finishes its
//! awaits before it changes anything, so a failed or cancelled one leaves the state as it was.
//! Every NFS call goes through [`Session::call`], which adds cancellation, an outer deadline,
//! one reconnect for reads and bounded uid cycling on one connection.

use std::future::Future;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::classifier::{RuleSet, RuleSources};
use crate::config::NifflerConfig;
use crate::core::display::unescape;
use crate::core::{Finding, ServerPath};
use crate::discovery::{
    NfsHost, Resolve, SystemResolver, TargetError, is_anonymous_uid, list_exports, resolve_host,
};
use crate::nfs::{
    AuthCreds, ConnectorFactory, CreateMode, DirEntry, FsStat, NfsAttrs, NfsError, NfsFh, NfsOps,
    NfsVersion, NfsVersionPref, NodeKind, Rejection, SetAttrs,
};
use crate::pipeline::conn::OpFuture;
use crate::pipeline::{
    ConnKey, ConnLimits, ConnectionManager, CredentialSet, HealthPolicy, HostRef, Lease, LeaseError,
};
use crate::shell::ShellControl;
use crate::shell::cleanup::{CLEANUP_LIMIT, PendingId, PendingRemote, PendingRemotes};
use crate::shell::cmd::Cx;
use crate::shell::completion::{QueryKind, RemoteName};
use crate::shell::config::ShellConfig;
use crate::shell::error::ShellError;
use crate::shell::exec::interrupted;
use crate::shell::format::handle_from_hex;
use crate::shell::line_reader::CompletionQuery;
use crate::shell::out::Out;
use crate::shell::path::{self, Anchor, Cwd, Follow, Node, ShellPath};
use crate::shell::record::{FileCounts, RecordAt, Recorder};
use crate::shell::remote_io::{FileReader, FileWriter, PutMode};
use crate::store::{RecordCounts, ScanOutcome};

/// Idle connections of a mount stay pooled this long: an operator pauses between commands.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// How long shutdown waits for retired mounts to close.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);
const LIST: &str = "list";
/// How long a listing serves completion before it is listed again.
const LISTING_TTL: Duration = Duration::from_secs(30);
/// Directories whose names completion keeps per mount.
const LISTINGS_KEPT: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpKind {
    /// May cycle identities and reconnect once.
    Read,
    /// One identity, never retried: a lost reply may or may not have been applied.
    Mutate,
}

/// What an operation is called in errors; `path` is a display path.
pub(crate) struct OpLabel {
    pub op: &'static str,
    pub path: String,
}

impl OpLabel {
    pub(crate) fn at(op: &'static str, n: &Node) -> Self {
        Self {
            op,
            path: n.path.display(),
        }
    }
}

/// A result and the identity that got it when that was not the session's own.
pub(crate) struct Via<T> {
    pub value: T,
    pub as_creds: Option<Arc<AuthCreds>>,
}

pub(crate) enum OpFail {
    Cancelled,
    Timeout,
    Nfs(NfsError),
}

impl OpFail {
    pub(crate) fn is_connection(&self) -> bool {
        match self {
            Self::Cancelled => false,
            Self::Timeout => true,
            Self::Nfs(e) => e.poisons_connection() || e.is_connectivity(),
        }
    }

    pub(crate) fn into_error(self, label: &OpLabel, kind: OpKind, limit: Duration) -> ShellError {
        let applied = kind == OpKind::Mutate && self.is_connection();
        match self {
            Self::Cancelled => ShellError::Cancelled,
            Self::Timeout if !applied => ShellError::Timeout {
                op: label.op,
                secs: limit.as_secs(),
            },
            Self::Timeout => ShellError::Nfs {
                op: label.op,
                path: label.path.clone(),
                source: NfsError::Timeout {
                    op: label.op,
                    after: limit,
                },
                maybe_applied: true,
            },
            Self::Nfs(source) => ShellError::Nfs {
                op: label.op,
                path: label.path.clone(),
                source,
                maybe_applied: applied,
            },
        }
    }
}

/// One operation on a lease, bounded by `limit` and `cancel`. A call dropped on either is
/// poisoned by the lease; a finished one returns its connection to the pool.
pub(crate) async fn guarded<T: Send, F>(
    lease: &mut Lease,
    cancel: &CancellationToken,
    limit: Duration,
    f: &mut F,
) -> Result<T, OpFail>
where
    F: for<'o> FnMut(&'o mut dyn NfsOps) -> OpFuture<'o, T> + Send,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(OpFail::Cancelled),
        r = tokio::time::timeout(limit, lease.call(|o| f(o))) => match r {
            Err(_) => Err(OpFail::Timeout),
            Ok(r) => r.map_err(OpFail::Nfs),
        },
    }
}

async fn race<F: Future>(cancel: &CancellationToken, fut: F) -> Result<F::Output, ShellError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(ShellError::Cancelled),
        r = fut => Ok(r),
    }
}

/// A lease for a chosen identity: a connect the server refused for it is that identity's
/// denial, not a connection failure.
fn identity_lease_error(m: &Mount, e: LeaseError) -> ShellError {
    match e {
        LeaseError::Connect(source) if source.should_cycle_uid() => ShellError::Nfs {
            op: "mount",
            path: m.export.to_string(),
            source,
            maybe_applied: false,
        },
        e => lease_error(&m.label, e),
    }
}

fn lease_error(host: &str, e: LeaseError) -> ShellError {
    match e {
        LeaseError::Cancelled => ShellError::Cancelled,
        LeaseError::ConnectTimeout(d) => ShellError::Timeout {
            op: "connect",
            secs: d.as_secs(),
        },
        source => ShellError::Connect {
            host: host.to_owned(),
            source,
        },
    }
}

/// v3 handles are opaque, so the object's own owner is the best guess. A v4 call walks the
/// whole path as the caller, so the deepest directory closed to "other" decides.
fn owner_hint(version: NfsVersion, at: &[Node]) -> Option<(u32, u32)> {
    let owner = |n: &Node| (n.attrs.uid, n.attrs.gid);
    if version == NfsVersion::V4
        && let Some(n) = at
            .iter()
            .rev()
            .find(|n| n.attrs.is_dir() && n.attrs.mode & 0o001 == 0)
    {
        return Some(owner(n));
    }
    at.last().map(owner)
}

/// An export typed by the operator: `\xNN` escapes are decoded leniently (as `exports` prints
/// them) and the canonical form is rebuilt, so connectors never see a non-canonical escape.
pub(crate) fn typed_export(s: &str) -> Result<ServerPath, ShellError> {
    let bytes = unescape(s).unwrap_or_else(|_| s.as_bytes().to_vec());
    let trimmed = match bytes.as_slice() {
        [rest @ .., b'/'] if !rest.is_empty() => rest,
        b => b,
    };
    if trimmed.is_empty() {
        return Err(ShellError::Usage("empty export path".into()));
    }
    if trimmed.contains(&0) {
        return Err(ShellError::Usage("NUL in export path".into()));
    }
    Ok(ServerPath::from_bytes(trimmed))
}

fn safe_name(n: &[u8]) -> bool {
    !n.is_empty() && n != b"." && n != b".." && !n.contains(&b'/') && !n.contains(&0)
}

fn last(at: &[Node]) -> &Node {
    at.last().expect("operations always name at least one node")
}

/// The shell's connection limits: one host, `[nfs] max_connections_per_host` connections, and
/// no breaker, so a host that failed is tried again on the next command.
pub(crate) fn shell_limits(cfg: &NifflerConfig) -> ConnLimits {
    let max = NonZeroUsize::new(cfg.nfs.max_connections_per_host).unwrap_or(NonZeroUsize::MIN);
    ConnLimits {
        max_total: max,
        idle_timeout: IDLE_TIMEOUT,
        max_idle_total: max.get(),
        health: HealthPolicy::Disabled,
        ..ConnLimits::from_config(cfg, max)
    }
}

/// One mounted export with its own connections; dropping or retiring it closes them.
pub(crate) struct Mount {
    export: ServerPath,
    version: NfsVersion,
    creds: Arc<AuthCreds>,
    conns: ConnectionManager,
    host: HostRef,
    label: Arc<str>,
    root: Node,
    cwd: Cwd,
    owners_verified: AtomicBool,
    listings: ListingCache,
}

/// Names of directories listed recently, for completion only.
#[derive(Default)]
struct ListingCache(Vec<(ShellPath, tokio::time::Instant, Arc<[RemoteName]>)>);

impl ListingCache {
    fn get(&self, dir: &ShellPath) -> Option<Arc<[RemoteName]>> {
        self.0
            .iter()
            .find(|(p, at, _)| p == dir && at.elapsed() < LISTING_TTL)
            .map(|(_, _, names)| Arc::clone(names))
    }

    fn put(&mut self, dir: ShellPath, names: Arc<[RemoteName]>) {
        self.0.retain(|(p, _, _)| *p != dir);
        if self.0.len() >= LISTINGS_KEPT {
            self.0.remove(0);
        }
        self.0.push((dir, tokio::time::Instant::now(), names));
    }
}

/// The names completion can offer: only UTF-8 ones can be typed.
fn completion_names(entries: &[DirEntry]) -> Arc<[RemoteName]> {
    entries
        .iter()
        .filter_map(|e| {
            Some(RemoteName {
                name: e.name.to_str()?.to_owned(),
                is_dir: e.attrs.is_dir(),
            })
        })
        .collect()
}

impl Mount {
    pub(crate) const fn export(&self) -> &ServerPath {
        &self.export
    }

    pub(crate) const fn version(&self) -> NfsVersion {
        self.version
    }

    pub(crate) const fn root(&self) -> &Node {
        &self.root
    }

    pub(crate) const fn cwd(&self) -> &Cwd {
        &self.cwd
    }

    /// The identity the mount was made with.
    pub(crate) const fn creds(&self) -> &Arc<AuthCreds> {
        &self.creds
    }

    /// This mount's pool, for the shared walker and fetcher.
    pub(crate) const fn conns(&self) -> (&ConnectionManager, &HostRef) {
        (&self.conns, &self.host)
    }

    /// Whether any object of this mount reported an owner the client mapped to a real uid,
    /// so an anonymous owner is the server's answer rather than a failed NFSv4 name lookup.
    pub(crate) fn owners_verified(&self) -> bool {
        self.owners_verified.load(Ordering::Relaxed)
    }

    pub(crate) fn saw(&self, a: &NfsAttrs) {
        if !is_anonymous_uid(a.uid) && a.uid != u32::MAX {
            self.owners_verified.store(true, Ordering::Relaxed);
        }
    }

    /// (open, idle) connections of this mount.
    pub(crate) fn connections(&self) -> (usize, usize) {
        self.conns
            .snapshot()
            .hosts
            .get(&**self.host.addr())
            .map_or((0, 0), |h| (h.open, h.idle))
    }
}

pub(crate) struct Mounted {
    pub export: ServerPath,
    pub version: NfsVersion,
    /// Under `version auto`, why v3 failed before v4 worked.
    pub v3_failed: Option<ShellError>,
}

pub(crate) enum Opened {
    Already,
    New {
        /// The export unmounted from the previous host, and that host's label.
        dropped: Option<(ServerPath, Arc<str>)>,
    },
}

pub(crate) enum VersionSet {
    Stored,
    Remounted { note: Option<String> },
}

/// Directory entries with names the shell cannot address removed and counted.
pub(crate) struct Listing {
    pub entries: Vec<DirEntry>,
    pub truncated: bool,
    pub incomplete: Option<NfsError>,
    pub hidden: u32,
    pub as_creds: Option<Arc<AuthCreds>>,
}

pub(crate) struct Session {
    cfg: Arc<ShellConfig>,
    factory: ConnectorFactory,
    limits: ConnLimits,
    resolver: Arc<dyn Resolve>,
    cancel: CancellationToken,
    tasks: TaskTracker,
    identity: Arc<AuthCreds>,
    version_pref: NfsVersionPref,
    auto_cycle: bool,
    harvested: Vec<AuthCreds>,
    creds: CredentialSet,
    max_attempts: NonZeroUsize,
    target: Option<NfsHost>,
    mount: Option<Mount>,
    local_dir: PathBuf,
    rules: OnceCell<Arc<RuleSet>>,
    recorder: Recorder,
    pending: PendingRemotes,
    /// The target's exports in display form, as `exports` or completion last listed them.
    exports_cache: Vec<String>,
}

impl Session {
    /// The factory is never forced to a version: `version_pref` alone decides.
    pub(crate) fn new(cfg: Arc<ShellConfig>) -> Result<Self, ShellError> {
        let opts = cfg.config.nfs.connect_options();
        let resolver = Arc::new(SystemResolver {
            timeout: opts.connect_timeout,
        });
        let factory = ConnectorFactory::new(opts, None)?;
        Ok(Self::with_parts(cfg, factory, resolver))
    }

    pub(crate) fn with_parts(
        cfg: Arc<ShellConfig>,
        factory: ConnectorFactory,
        resolver: Arc<dyn Resolve>,
    ) -> Self {
        let c = &cfg.config;
        let identity = Arc::new(c.auth.creds());
        let max_attempts = NonZeroUsize::new(c.auth.max_uid_attempts).unwrap_or(NonZeroUsize::MIN);
        let auto_cycle = c.shell.auto_cycle;
        let local_dir = std::env::current_dir()
            .and_then(std::fs::canonicalize)
            .unwrap_or_else(|_| PathBuf::from("."));
        Self {
            limits: shell_limits(c),
            version_pref: c.nfs.version,
            creds: CredentialSet::new((*identity).clone(), [], auto_cycle, max_attempts),
            identity,
            auto_cycle,
            max_attempts,
            factory,
            resolver,
            cancel: CancellationToken::new(),
            tasks: TaskTracker::new(),
            harvested: Vec::new(),
            target: None,
            mount: None,
            local_dir,
            rules: OnceCell::new(),
            recorder: Recorder::new(c.output.db_path.clone()),
            pending: PendingRemotes::default(),
            exports_cache: Vec::new(),
            cfg,
        }
    }

    pub(crate) async fn preflight(&self) -> Result<(), ShellError> {
        Ok(self.factory.preflight().await?)
    }

    pub(crate) fn config(&self) -> &NifflerConfig {
        &self.cfg.config
    }

    pub(crate) const fn factory(&self) -> &ConnectorFactory {
        &self.factory
    }

    pub(crate) const fn target(&self) -> Option<&NfsHost> {
        self.target.as_ref()
    }

    pub(crate) fn mount(&self) -> Result<&Mount, ShellError> {
        self.mount.as_ref().ok_or(ShellError::NotMounted)
    }

    pub(crate) const fn mounted(&self) -> Option<&Mount> {
        self.mount.as_ref()
    }

    pub(crate) fn identity(&self) -> &AuthCreds {
        &self.identity
    }

    pub(crate) const fn version_pref(&self) -> NfsVersionPref {
        self.version_pref
    }

    pub(crate) const fn auto_cycle(&self) -> bool {
        self.auto_cycle
    }

    pub(crate) fn set_auto_cycle(&mut self, on: bool) {
        self.auto_cycle = on;
        self.rebuild_creds();
    }

    pub(crate) const fn max_attempts(&self) -> NonZeroUsize {
        self.max_attempts
    }

    pub(crate) fn harvested(&self) -> &[AuthCreds] {
        &self.harvested
    }

    /// Appends the identities not known yet, in order; returns how many were new.
    pub(crate) fn add_harvested(&mut self, creds: Vec<AuthCreds>) -> usize {
        let before = self.harvested.len();
        for c in creds {
            if c != *self.identity && !self.harvested.contains(&c) {
                self.harvested.push(c);
            }
        }
        self.rebuild_creds();
        self.harvested.len() - before
    }

    fn rebuild_creds(&mut self) {
        self.creds = CredentialSet::new(
            (*self.identity).clone(),
            self.harvested.iter().cloned(),
            self.auto_cycle,
            self.max_attempts,
        );
    }

    pub(crate) fn local_dir(&self) -> &Path {
        &self.local_dir
    }

    pub(crate) fn set_local_dir(&mut self, dir: PathBuf) {
        self.local_dir = dir;
    }

    pub(crate) fn set_cwd(&mut self, frames: Vec<Node>) -> Result<(), ShellError> {
        let m = self.mount.as_mut().ok_or(ShellError::NotMounted)?;
        m.cwd = Cwd::from_frames(frames);
        Ok(())
    }

    /// Loaded on first use, off the async workers.
    pub(crate) async fn rules(&self) -> Result<Arc<RuleSet>, ShellError> {
        let sources = RuleSources::from(&self.cfg.config.rules);
        self.rules
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || RuleSet::load(&sources))
                    .await
                    .map_err(|e| ShellError::Terminal(format!("loading rules: {e}")))?
                    .map(Arc::new)
                    .map_err(ShellError::Rules)
            })
            .await
            .cloned()
    }

    fn op_limit(&self, op: &str) -> Duration {
        let o = self.factory.options();
        if op == LIST {
            o.dir_timeout + o.rpc_timeout
        } else {
            Duration::from_secs(self.cfg.config.shell.op_timeout_secs)
        }
    }

    fn retire(&self, m: Mount) {
        self.retire_conns(m.conns);
    }

    fn retire_conns(&self, conns: ConnectionManager) {
        self.tasks.spawn(async move { conns.shutdown().await });
    }

    /// `spec` is an IP literal or a host name; without a proxy a name is resolved here, so a
    /// typo fails at `open`. A new target unmounts the old one.
    pub(crate) async fn open(&mut self, cx: &Cx, spec: &str) -> Result<Opened, ShellError> {
        let proxy = self.factory.options().proxy.is_some();
        let host = race(&cx.cancel, resolve_host(spec, &*self.resolver, proxy))
            .await?
            .map_err(|e| match e {
                TargetError::Resolve { .. } => ShellError::Resolve {
                    host: spec.to_owned(),
                    source: e,
                },
                e => ShellError::Usage(e.to_string()),
            })?;
        if self
            .target
            .as_ref()
            .is_some_and(|t| t.label == host.label && t.addr == host.addr)
        {
            return Ok(Opened::Already);
        }
        let old = self.mount.take();
        self.exports_cache.clear();
        let old_label = self.target.replace(host).map(|t| t.label);
        let dropped = old.map(|m| {
            let export = m.export.clone();
            self.retire(m);
            (export, old_label.unwrap_or_else(|| "?".into()))
        });
        Ok(Opened::New { dropped })
    }

    pub(crate) async fn mount_export(
        &mut self,
        cx: &Cx,
        export: &str,
    ) -> Result<Mounted, ShellError> {
        let target = self.target.clone().ok_or(ShellError::NoHost)?;
        let export = typed_export(export)?;
        let versions: &[NfsVersion] = match self.version_pref {
            NfsVersionPref::V3 => &[NfsVersion::V3],
            NfsVersionPref::V4 => &[NfsVersion::V4],
            NfsVersionPref::Auto if self.factory.v4_available() => {
                &[NfsVersion::V3, NfsVersion::V4]
            }
            NfsVersionPref::Auto => &[NfsVersion::V3],
        };
        let mut attempts = Vec::new();
        for &v in versions {
            match self
                .connect_mount(cx, &target, &export, v, Arc::clone(&self.identity))
                .await
            {
                Ok(new) => {
                    if let Some(old) = self.mount.replace(new) {
                        self.retire(old);
                    }
                    return Ok(Mounted {
                        export,
                        version: v,
                        v3_failed: attempts.pop().map(|(_, e)| e),
                    });
                }
                Err(ShellError::Cancelled) => return Err(ShellError::Cancelled),
                Err(e) => attempts.push((v, e)),
            }
        }
        Err(ShellError::MountFailed {
            export: export.to_string(),
            attempts,
        })
    }

    /// A fresh manager for one (export, version), checked with a GETATTR of the root.
    async fn connect_mount(
        &self,
        cx: &Cx,
        target: &NfsHost,
        export: &ServerPath,
        version: NfsVersion,
        creds: Arc<AuthCreds>,
    ) -> Result<Mount, ShellError> {
        let conns = ConnectionManager::new(
            self.factory.clone(),
            self.limits.clone(),
            self.cancel.child_token(),
        );
        let host = conns.host(&target.addr);
        let key = ConnKey {
            export: export.clone(),
            version,
            creds: Arc::clone(&creds),
        };
        let limit = self.op_limit("getattr");
        let root = async {
            let mut lease = race(&cx.cancel, conns.lease(&host, key))
                .await?
                .map_err(|e| lease_error(&target.label, e))?;
            let fh = lease.root().clone();
            let attrs = guarded(&mut lease, &cx.cancel, limit, &mut getattr_op(fh.clone()))
                .await
                .map_err(|f| {
                    let label = OpLabel {
                        op: "getattr",
                        path: "/".into(),
                    };
                    f.into_error(&label, OpKind::Read, limit)
                })?;
            Ok(Node {
                fh,
                attrs,
                path: ShellPath::root(),
            })
        }
        .await;
        match root {
            Ok(root) => {
                conns.spawn_reaper();
                let m = Mount {
                    export: export.clone(),
                    version,
                    creds,
                    conns,
                    host,
                    label: Arc::clone(&target.label),
                    cwd: Cwd::root(root.clone()),
                    root,
                    owners_verified: AtomicBool::new(false),
                    listings: ListingCache::default(),
                };
                m.saw(&m.root.attrs);
                Ok(m)
            }
            Err(e) => {
                self.retire_conns(conns);
                Err(e)
            }
        }
    }

    pub(crate) fn umount(&mut self) -> Option<ServerPath> {
        let m = self.mount.take()?;
        let export = m.export.clone();
        self.retire(m);
        Some(export)
    }

    /// Switches identity only after the new one reached the export root (on the pooled
    /// connection when there is one). Returns a warning when the cwd is closed to it.
    pub(crate) async fn set_identity(
        &mut self,
        cx: &Cx,
        creds: AuthCreds,
    ) -> Result<Option<String>, ShellError> {
        let creds = Arc::new(creds);
        if let Some(m) = &self.mount {
            let key = ConnKey {
                export: m.export.clone(),
                version: m.version,
                creds: Arc::clone(&creds),
            };
            let label = OpLabel {
                op: "getattr",
                path: "/".into(),
            };
            let mut lease = race(&cx.cancel, m.conns.lease(&m.host, key))
                .await?
                .map_err(|e| identity_lease_error(m, e))?;
            let limit = self.op_limit(label.op);
            guarded(
                &mut lease,
                &cx.cancel,
                limit,
                &mut getattr_op(m.root.fh.clone()),
            )
            .await
            .map_err(|f| f.into_error(&label, OpKind::Read, limit))?;
        }
        self.identity = Arc::clone(&creds);
        if let Some(m) = &mut self.mount {
            m.creds = Arc::clone(&creds);
        }
        self.rebuild_creds();
        let Some(m) = &self.mount else {
            return Ok(None);
        };
        let cwd = m.cwd.node();
        let check = self
            .call_in(
                m,
                cx,
                OpLabel::at("getattr", cwd),
                OpKind::Mutate,
                m.cwd.frames(),
                getattr_op(cwd.fh.clone()),
            )
            .await;
        Ok(match check {
            Err(e) if e.nfs().is_some_and(NfsError::is_permission_denied) => Some(format!(
                "cwd {} not accessible as uid {}",
                cwd.path.display(),
                creds.uid
            )),
            Err(ShellError::Cancelled) => return Err(ShellError::Cancelled),
            _ => None,
        })
    }

    /// Stores the preference; a forced version other than the mount's remounts on a fresh
    /// manager and carries the cwd over by name. A failed remount keeps the old mount.
    pub(crate) async fn set_version_pref(
        &mut self,
        cx: &Cx,
        pref: NfsVersionPref,
    ) -> Result<VersionSet, ShellError> {
        let (Some(want), Some(m), Some(target)) = (pref.forced(), &self.mount, &self.target) else {
            self.version_pref = pref;
            return Ok(VersionSet::Stored);
        };
        if m.version == want {
            self.version_pref = pref;
            return Ok(VersionSet::Stored);
        }
        let mut new = self
            .connect_mount(cx, target, &m.export, want, Arc::clone(&m.creds))
            .await?;
        let old_cwd = m.cwd.node().path.clone();
        let note = match old_cwd.anchor() {
            Anchor::Handle(_) => Some(format!(
                "cwd {} is a handle and cannot carry over; now at /",
                old_cwd.display()
            )),
            Anchor::Root => {
                let mut frames = vec![new.root.clone()];
                let mut lost = false;
                for name in old_cwd.names() {
                    let parent = last(&frames);
                    let path = parent.path.child(name);
                    let r = self
                        .call_in(
                            &new,
                            cx,
                            OpLabel {
                                op: "lookup",
                                path: path.display(),
                            },
                            OpKind::Read,
                            &frames,
                            lookup_op(parent.fh.clone(), name.to_vec()),
                        )
                        .await;
                    match r {
                        Ok((
                            Via {
                                value: (fh, attrs), ..
                            },
                            _,
                        )) if attrs.is_dir() => {
                            frames.push(Node { fh, attrs, path });
                        }
                        Err(ShellError::Cancelled) => {
                            self.retire(new);
                            return Err(ShellError::Cancelled);
                        }
                        _ => {
                            lost = true;
                            break;
                        }
                    }
                }
                if lost {
                    frames.truncate(1);
                }
                new.cwd = Cwd::from_frames(frames);
                lost.then(|| {
                    format!(
                        "cwd {} not found over NFS{}; now at /",
                        old_cwd.display(),
                        want.as_str()
                    )
                })
            }
        };
        if let Some(old) = self.mount.replace(new) {
            self.retire(old);
        }
        self.version_pref = pref;
        Ok(VersionSet::Remounted { note })
    }

    /// v3: a hex handle that must name a directory, which becomes a handle-anchored cwd. v4
    /// handles are paths, so `arg` (a path, or the hex of one) is resolved like `cd`.
    pub(crate) async fn set_handle(&mut self, cx: &Cx, arg: &str) -> Result<(), ShellError> {
        let version = self.mount()?.version;
        match version {
            NfsVersion::V3 => {
                let fh = handle_from_hex(arg, version.max_fh_len())?;
                let path = ShellPath::anchored(fh.clone());
                let label = OpLabel {
                    op: "getattr",
                    path: path.display(),
                };
                let attrs = self
                    .call(cx, label, OpKind::Read, &[], getattr_op(fh.clone()))
                    .await?
                    .value;
                if !attrs.is_dir() {
                    return Err(ShellError::NotDir(path.display()));
                }
                self.set_cwd(vec![Node { fh, attrs, path }])
            }
            NfsVersion::V4 => {
                let target = if arg.starts_with('/') {
                    arg.to_owned()
                } else {
                    let bytes = handle_from_hex(arg, version.max_fh_len())?;
                    String::from_utf8(bytes.as_bytes().to_vec())
                        .ok()
                        .filter(|p| p.starts_with('/'))
                        .ok_or_else(|| {
                            ShellError::Usage(
                                "an NFSv4 handle is a UTF-8 path starting with '/'".into(),
                            )
                        })?
                };
                if target.len() > version.max_fh_len() {
                    return Err(ShellError::Usage(format!(
                        "an NFSv4 handle is at most {} bytes",
                        version.max_fh_len()
                    )));
                }
                let frames = path::resolve(self, cx, &target, Follow::All).await?;
                let node = last(&frames);
                if !node.attrs.is_dir() {
                    return Err(ShellError::NotDir(node.path.display()));
                }
                self.set_cwd(frames)
            }
        }
    }

    /// Looks the cwd up again by name from the root after a stale handle. False when there
    /// is nothing to look up (the root itself, or a handle-anchored cwd).
    pub(crate) async fn revalidate_cwd(&mut self, cx: &Cx) -> Result<bool, ShellError> {
        let m = self.mount()?;
        let cwd = m.cwd.node();
        if m.cwd.frames().len() < 2 || !matches!(cwd.path.anchor(), Anchor::Root) {
            return Ok(false);
        }
        let names: Vec<Vec<u8>> = cwd.path.names().map(<[u8]>::to_vec).collect();
        let mut frames = vec![m.root.clone()];
        for name in names {
            let node = self.lookup(cx, &frames, &name).await?;
            frames.push(node);
        }
        self.set_cwd(frames)?;
        Ok(true)
    }

    pub(crate) async fn call<T: Send, F>(
        &self,
        cx: &Cx,
        label: OpLabel,
        kind: OpKind,
        at: &[Node],
        f: F,
    ) -> Result<Via<T>, ShellError>
    where
        F: for<'o> FnMut(&'o mut dyn NfsOps) -> OpFuture<'o, T> + Send,
    {
        self.call_keep(cx, label, kind, at, f).await.map(|(v, _)| v)
    }

    /// [`call`](Self::call), handing back the lease that answered.
    pub(crate) async fn call_keep<T: Send, F>(
        &self,
        cx: &Cx,
        label: OpLabel,
        kind: OpKind,
        at: &[Node],
        f: F,
    ) -> Result<(Via<T>, Lease), ShellError>
    where
        F: for<'o> FnMut(&'o mut dyn NfsOps) -> OpFuture<'o, T> + Send,
    {
        self.call_in(self.mount()?, cx, label, kind, at, f).await
    }

    async fn call_in<T: Send, F>(
        &self,
        m: &Mount,
        cx: &Cx,
        label: OpLabel,
        kind: OpKind,
        at: &[Node],
        mut f: F,
    ) -> Result<(Via<T>, Lease), ShellError>
    where
        F: for<'o> FnMut(&'o mut dyn NfsOps) -> OpFuture<'o, T> + Send,
    {
        let cands: Vec<Arc<AuthCreds>> = match kind {
            OpKind::Read => self
                .creds
                .candidates(Some(&m.creds), owner_hint(m.version, at))
                .collect(),
            OpKind::Mutate => vec![Arc::clone(&m.creds)],
        };
        let limit = self.op_limit(label.op);
        let mut tried = Vec::new();
        let mut i = 0;
        let mut lease = self
            .lease_from(m, cx, &label, kind, &cands, &mut i, &mut tried)
            .await?;
        let mut reconnected = false;
        while let Some(cand) = cands.get(i) {
            let step = match lease.set_creds(cand) {
                Ok(()) => guarded(&mut lease, &cx.cancel, limit, &mut f).await,
                Err(e) => Err(OpFail::Nfs(e)),
            };
            match step {
                Ok(value) => {
                    let as_creds = (**cand != *m.creds).then(|| Arc::clone(cand));
                    return Ok((Via { value, as_creds }, lease));
                }
                Err(OpFail::Nfs(e)) if kind == OpKind::Read && e.should_cycle_uid() => {
                    tried.push(cand.uid);
                    i += 1;
                }
                Err(fail) if kind == OpKind::Read && !reconnected && fail.is_connection() => {
                    reconnected = true;
                    drop(lease);
                    lease = self
                        .lease_from(m, cx, &label, kind, &cands, &mut i, &mut tried)
                        .await?;
                }
                Err(fail) => return Err(fail.into_error(&label, kind, limit)),
            }
        }
        Err(self.exhausted(&label, kind, tried))
    }

    /// A lease for `cands[*i]`; a connect the server refused for that identity moves on to
    /// the next one.
    #[allow(clippy::too_many_arguments)]
    async fn lease_from(
        &self,
        m: &Mount,
        cx: &Cx,
        label: &OpLabel,
        kind: OpKind,
        cands: &[Arc<AuthCreds>],
        i: &mut usize,
        tried: &mut Vec<u32>,
    ) -> Result<Lease, ShellError> {
        while let Some(cand) = cands.get(*i) {
            let key = ConnKey {
                export: m.export.clone(),
                version: m.version,
                creds: Arc::clone(cand),
            };
            match race(&cx.cancel, m.conns.lease(&m.host, key)).await? {
                Ok(lease) => return Ok(lease),
                Err(LeaseError::Connect(e)) if e.should_cycle_uid() => {
                    tried.push(cand.uid);
                    *i += 1;
                }
                Err(e) => return Err(lease_error(&m.label, e)),
            }
        }
        Err(self.exhausted(label, kind, std::mem::take(tried)))
    }

    fn exhausted(&self, label: &OpLabel, kind: OpKind, tried: Vec<u32>) -> ShellError {
        match kind {
            OpKind::Mutate => ShellError::Nfs {
                op: label.op,
                path: label.path.clone(),
                source: NfsError::PermissionDenied,
                maybe_applied: false,
            },
            OpKind::Read => ShellError::Denied {
                op: label.op,
                path: label.path.clone(),
                tried,
                cycling: self.auto_cycle,
            },
        }
    }

    pub(crate) async fn getattr(&self, cx: &Cx, at: &[Node]) -> Result<NfsAttrs, ShellError> {
        let n = last(at);
        let attrs = self
            .call(
                cx,
                OpLabel::at("getattr", n),
                OpKind::Read,
                at,
                getattr_op(n.fh.clone()),
            )
            .await?
            .value;
        self.saw(&attrs);
        Ok(attrs)
    }

    fn saw(&self, a: &NfsAttrs) {
        if let Some(m) = &self.mount {
            m.saw(a);
        }
    }

    pub(crate) async fn lookup(
        &self,
        cx: &Cx,
        dir: &[Node],
        name: &[u8],
    ) -> Result<Node, ShellError> {
        let parent = last(dir);
        let path = parent.path.child(name);
        let label = OpLabel {
            op: "lookup",
            path: path.display(),
        };
        let (fh, attrs) = self
            .call(
                cx,
                label,
                OpKind::Read,
                dir,
                lookup_op(parent.fh.clone(), name.to_vec()),
            )
            .await?
            .value;
        self.saw(&attrs);
        Ok(Node { fh, attrs, path })
    }

    pub(crate) async fn list(&self, cx: &Cx, dir: &[Node]) -> Result<Listing, ShellError> {
        let n = last(dir);
        let fh = n.fh.clone();
        let via = self
            .call(cx, OpLabel::at(LIST, n), OpKind::Read, dir, move |o| {
                let fh = fh.clone();
                Box::pin(async move { o.read_dir(&fh).await })
            })
            .await?;
        let l = via.value;
        let listed = l.entries.len();
        let entries: Vec<DirEntry> = l
            .entries
            .into_iter()
            .filter(|e| safe_name(e.name.as_bytes()))
            .collect();
        for e in &entries {
            self.saw(&e.attrs);
        }
        let rejected = u32::try_from(listed - entries.len()).unwrap_or(u32::MAX);
        Ok(Listing {
            entries,
            truncated: l.truncated,
            incomplete: l.incomplete,
            hidden: l.skipped.saturating_add(rejected),
            as_creds: via.as_creds,
        })
    }

    pub(crate) async fn readlink(&self, cx: &Cx, at: &[Node]) -> Result<Vec<u8>, ShellError> {
        let n = last(at);
        let fh = n.fh.clone();
        self.call(cx, OpLabel::at("readlink", n), OpKind::Read, at, move |o| {
            let fh = fh.clone();
            Box::pin(async move { o.readlink(&fh).await })
        })
        .await
        .map(|v| v.value)
    }

    pub(crate) async fn fsstat(&self, cx: &Cx, at: &[Node]) -> Result<FsStat, ShellError> {
        let n = last(at);
        let fh = n.fh.clone();
        self.call(cx, OpLabel::at("fsstat", n), OpKind::Read, at, move |o| {
            let fh = fh.clone();
            Box::pin(async move { o.fsstat(&fh).await })
        })
        .await
        .map(|v| v.value)
    }

    /// The first READ cycles identities; the reader keeps the lease that answered.
    pub(crate) async fn open_read(&self, cx: &Cx, file: &[Node]) -> Result<FileReader, ShellError> {
        let chunk = self.cfg.config.scanner.read_chunk_size;
        let n = last(file);
        let fh = n.fh.clone();
        let label = OpLabel::at("read", n);
        let limit = self.op_limit(label.op);
        let read_fh = fh.clone();
        let (via, lease) = self
            .call_keep(cx, OpLabel::at("read", n), OpKind::Read, file, move |o| {
                let fh = read_fh.clone();
                Box::pin(async move { o.read(&fh, 0, chunk).await })
            })
            .await?;
        FileReader::new(lease, fh, n.attrs.size, chunk, limit, label, via)
    }

    pub(crate) async fn setattr(
        &self,
        cx: &Cx,
        at: &[Node],
        attrs: SetAttrs,
    ) -> Result<(), ShellError> {
        let n = last(at);
        let fh = n.fh.clone();
        self.call(
            cx,
            OpLabel::at("setattr", n),
            OpKind::Mutate,
            at,
            move |o| {
                let (fh, attrs) = (fh.clone(), attrs.clone());
                Box::pin(async move { o.setattr(&fh, attrs).await })
            },
        )
        .await
        .map(|v| v.value)
    }

    fn in_dir(op: &'static str, dir: &[Node], name: &str) -> (OpLabel, NfsFh, Vec<u8>) {
        let d = last(dir);
        let label = OpLabel {
            op,
            path: d.path.child(name.as_bytes()).display(),
        };
        (label, d.fh.clone(), name.as_bytes().to_vec())
    }

    pub(crate) async fn mkdir(&self, cx: &Cx, dir: &[Node], name: &str) -> Result<(), ShellError> {
        let (label, fh, name) = Self::in_dir("mkdir", dir, name);
        self.call(cx, label, OpKind::Mutate, dir, move |o| {
            let (fh, name) = (fh.clone(), name.clone());
            Box::pin(async move { o.mkdir(&fh, &name, 0o755).await.map(drop) })
        })
        .await
        .map(|v| v.value)
    }

    pub(crate) async fn remove(
        &self,
        cx: &Cx,
        dir: &[Node],
        name: &str,
        is_dir: bool,
    ) -> Result<(), ShellError> {
        let op = if is_dir { "rmdir" } else { "rm" };
        let (label, fh, name) = Self::in_dir(op, dir, name);
        self.call(cx, label, OpKind::Mutate, dir, move |o| {
            let (fh, name) = (fh.clone(), name.clone());
            Box::pin(async move {
                if is_dir {
                    o.rmdir(&fh, &name).await
                } else {
                    o.remove(&fh, &name).await
                }
            })
        })
        .await
        .map(|v| v.value)
    }

    pub(crate) async fn rename(
        &self,
        cx: &Cx,
        from: (&[Node], &str),
        to: (&[Node], &str),
    ) -> Result<(), ShellError> {
        let (label, from_fh, from_name) = Self::in_dir("mv", from.0, from.1);
        let (_, to_fh, to_name) = Self::in_dir("mv", to.0, to.1);
        self.call(cx, label, OpKind::Mutate, from.0, move |o| {
            let (ff, fname, tf, tname) = (
                from_fh.clone(),
                from_name.clone(),
                to_fh.clone(),
                to_name.clone(),
            );
            Box::pin(async move { o.rename(&ff, &fname, &tf, &tname).await })
        })
        .await
        .map(|v| v.value)
    }

    pub(crate) async fn link(
        &self,
        cx: &Cx,
        target: &Node,
        dir: &[Node],
        name: &str,
    ) -> Result<(), ShellError> {
        let (label, fh, name) = Self::in_dir("ln", dir, name);
        let target = target.fh.clone();
        self.call(cx, label, OpKind::Mutate, dir, move |o| {
            let (t, fh, name) = (target.clone(), fh.clone(), name.clone());
            Box::pin(async move { o.link(&t, &fh, &name).await })
        })
        .await
        .map(|v| v.value)
    }

    pub(crate) async fn symlink(
        &self,
        cx: &Cx,
        dir: &[Node],
        name: &str,
        text: &str,
    ) -> Result<(), ShellError> {
        let (label, fh, name) = Self::in_dir("symlink", dir, name);
        let text = text.as_bytes().to_vec();
        self.call(cx, label, OpKind::Mutate, dir, move |o| {
            let (fh, name, text) = (fh.clone(), name.clone(), text.clone());
            Box::pin(async move { o.symlink(&fh, &name, &text, 0o777).await.map(drop) })
        })
        .await
        .map(|v| v.value)
    }

    pub(crate) async fn mknod(
        &self,
        cx: &Cx,
        dir: &[Node],
        name: &str,
        kind: NodeKind,
        spec: Option<(u32, u32)>,
    ) -> Result<(), ShellError> {
        let (label, fh, name) = Self::in_dir("mknod", dir, name);
        self.call(cx, label, OpKind::Mutate, dir, move |o| {
            let (fh, name) = (fh.clone(), name.clone());
            Box::pin(async move { o.mknod(&fh, &name, kind, 0o644, spec).await.map(drop) })
        })
        .await
        .map(|v| v.value)
    }

    /// A file to write `leaf` in `dir` through, on one lease as the session's identity (writes
    /// never cycle). `New` creates exclusively; `Replace` truncates an existing regular file with
    /// SETATTR, never with a truncating CREATE. The registration made before the request that
    /// changes the file stays until [`FileWriter::finish`] settles it.
    pub(crate) async fn open_write(
        &mut self,
        cx: &Cx,
        dir: &[Node],
        leaf: &str,
        mode: PutMode,
    ) -> Result<FileWriter, ShellError> {
        let creds = Arc::clone(&self.mount()?.creds);
        let mut lease = self.lease_as(&cx.cancel, creds).await?;
        let d = last(dir);
        let label = OpLabel {
            op: "put",
            path: d.path.child(leaf.as_bytes()).display(),
        };
        let limit = self.op_limit(label.op);
        let (dir_fh, name) = (d.fh.clone(), leaf.as_bytes().to_vec());
        let mut look = mode == PutMode::Replace;
        let mut looked_twice = false;
        loop {
            if look {
                let found = guarded(&mut lease, &cx.cancel, limit, &mut |o| {
                    let (fh, name) = (dir_fh.clone(), name.clone());
                    Box::pin(async move { o.lookup(&fh, &name).await })
                })
                .await;
                match found {
                    Ok((_, a)) if a.is_dir() => return Err(ShellError::IsDir(label.path)),
                    Ok((_, a)) if !a.is_file() => return Err(ShellError::NotFile(label.path)),
                    Ok((fh, _)) => {
                        let id = self.pend(PendingRemote::Report(format!(
                            "put interrupted: {} was truncated and is incomplete",
                            label.path
                        )));
                        let set = SetAttrs {
                            size: Some(0),
                            ..SetAttrs::default()
                        };
                        let truncated = guarded(&mut lease, &cx.cancel, limit, &mut |o| {
                            let (fh, set) = (fh.clone(), set.clone());
                            Box::pin(async move { o.setattr(&fh, set).await })
                        })
                        .await;
                        return match truncated {
                            Ok(()) => Ok(FileWriter::new(lease, fh, limit, label, id)),
                            Err(f) => Err(self.failed_write(id, f, &label, limit)),
                        };
                    }
                    Err(OpFail::Nfs(e)) if e.is_not_found() => {}
                    Err(f) => return Err(f.into_error(&label, OpKind::Read, limit)),
                }
            }
            let id = self.pend(PendingRemote::Report(format!(
                "put interrupted: {} may be incomplete",
                label.path
            )));
            let created = guarded(&mut lease, &cx.cancel, limit, &mut |o| {
                let (fh, name) = (dir_fh.clone(), name.clone());
                Box::pin(async move { o.create(&fh, &name, 0o644, CreateMode::Exclusive).await })
            })
            .await;
            match created {
                Ok((fh, _)) => return Ok(FileWriter::new(lease, fh, limit, label, id)),
                Err(OpFail::Nfs(NfsError::Rejected(Rejection::Exists))) => {
                    self.settle(id);
                    if mode == PutMode::Replace && !looked_twice {
                        looked_twice = true;
                        look = true;
                        continue;
                    }
                    return Err(ShellError::Exists(format!(
                        "{}: remote file exists (use put -f)",
                        label.path
                    )));
                }
                Err(f) => return Err(self.failed_write(id, f, &label, limit)),
            }
        }
    }

    /// A write that certainly changed nothing settles its registration; one whose outcome is
    /// unknown (cancelled, timed out, connection lost) keeps it for the cleanup report.
    fn failed_write(
        &mut self,
        id: PendingId,
        f: OpFail,
        label: &OpLabel,
        limit: Duration,
    ) -> ShellError {
        if !matches!(f, OpFail::Cancelled) && !f.is_connection() {
            self.settle(id);
        }
        f.into_error(label, OpKind::Mutate, limit)
    }

    /// A lease as `creds` on the mount (the pooled connection switched with `set_auth` when
    /// there is one), for the squash probe. A connect refused to `creds` is
    /// `ShellError::Nfs { op: "mount", .. }` with the server's error.
    pub(crate) async fn lease_as(
        &self,
        cancel: &CancellationToken,
        creds: Arc<AuthCreds>,
    ) -> Result<Lease, ShellError> {
        let m = self.mount()?;
        let key = ConnKey {
            export: m.export.clone(),
            version: m.version,
            creds,
        };
        race(cancel, m.conns.lease(&m.host, key))
            .await?
            .map_err(|e| identity_lease_error(m, e))
    }

    pub(crate) fn guard_limit(&self) -> Duration {
        self.op_limit("op")
    }

    pub(crate) fn rpc_timeout(&self) -> Duration {
        self.factory.options().rpc_timeout
    }

    /// Registers a remote side effect before the request that makes it.
    pub(crate) fn pend(&mut self, p: PendingRemote) -> PendingId {
        self.pending.add(p)
    }

    pub(crate) fn settle(&mut self, id: PendingId) {
        self.pending.settle(id);
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Cleans up what a failed, cancelled or dropped command left registered, each on a
    /// fresh lease with its own deadline, so the command's cancellation does not stop it. A
    /// further interrupt does: what is left is named instead.
    pub(crate) async fn run_cleanups(&mut self, out: &Out, ctl: &mut ShellControl) {
        let since = std::time::Instant::now();
        let mut stopped = false;
        for p in self.pending.take() {
            match p {
                PendingRemote::Remove {
                    dir,
                    name,
                    creds,
                    display,
                } => {
                    let removed = if stopped {
                        None
                    } else {
                        tokio::select! {
                            r = self.remove_as(dir, name, creds) => Some(r),
                            () = interrupted(ctl, since) => None,
                        }
                    };
                    match removed {
                        Some(Ok(())) => out.note(&format!("removed probe file {display}")),
                        Some(Err(e)) => {
                            out.warn(&format!("probe file left on server: {display} ({e})"));
                        }
                        None => {
                            stopped = true;
                            out.warn(&format!(
                                "probe file left on server: {display} (interrupted)"
                            ));
                        }
                    }
                }
                PendingRemote::Report(msg) => out.warn(&msg),
            }
        }
    }

    /// After a command was dropped mid-flight: what completion cached may be half-updated.
    pub(crate) fn after_abort(&mut self) {
        self.forget_listings();
    }

    /// Completion stops trusting cached names (a command changed names or what this
    /// identity may list).
    pub(crate) fn forget_listings(&mut self) {
        if let Some(m) = &mut self.mount {
            m.listings = ListingCache::default();
        }
    }

    pub(crate) fn remember_listing(&mut self, dir: &ShellPath, entries: &[DirEntry]) {
        if let Some(m) = &mut self.mount {
            m.listings.put(dir.clone(), completion_names(entries));
        }
    }

    pub(crate) fn remember_exports(&mut self, exports: Vec<String>) {
        self.exports_cache = exports;
    }

    /// Answers the editor thread within `[shell] completion_timeout_ms`, printing nothing;
    /// a failure is an empty answer.
    pub(crate) async fn complete_query(&mut self, q: CompletionQuery, quiet: &Out) {
        let shell = &self.cfg.config.shell;
        let names = if shell.complete_remote {
            let limit = Duration::from_millis(shell.completion_timeout_ms);
            let cx = Cx {
                out: quiet.clone(),
                cancel: CancellationToken::new(),
            };
            let names = match q.kind {
                QueryKind::Exports => tokio::time::timeout(limit, self.export_names()).await,
                QueryKind::RemoteDir(dir) => {
                    tokio::time::timeout(limit, self.dir_names(&cx, &dir)).await
                }
            };
            names.unwrap_or_default()
        } else {
            Vec::new()
        };
        let _ = q.reply.try_send(names);
    }

    async fn export_names(&mut self) -> Vec<RemoteName> {
        if self.exports_cache.is_empty()
            && let Some(target) = &self.target
            && let Ok(list) = list_exports(&*self.factory.probe(), target).await
        {
            self.exports_cache = list.into_iter().map(|e| e.path).collect();
        }
        self.exports_cache
            .iter()
            .map(|p| RemoteName {
                name: p.clone(),
                is_dir: false,
            })
            .collect()
    }

    async fn dir_names(&mut self, cx: &Cx, dir: &str) -> Vec<RemoteName> {
        let Some(m) = self.mount.as_ref() else {
            return Vec::new();
        };
        let frames = if dir.is_empty() {
            m.cwd.frames().to_vec()
        } else {
            match path::resolve(self, cx, dir, Follow::All).await {
                Ok(f) => f,
                Err(_) => return Vec::new(),
            }
        };
        let node = last(&frames);
        if !node.attrs.is_dir() {
            return Vec::new();
        }
        if let Some(hit) = self.mount.as_ref().and_then(|m| m.listings.get(&node.path)) {
            return hit.to_vec();
        }
        let Ok(l) = self.list(cx, &frames).await else {
            return Vec::new();
        };
        self.remember_listing(&node.path, &l.entries);
        completion_names(&l.entries).to_vec()
    }

    async fn remove_as(
        &self,
        dir: NfsFh,
        name: String,
        creds: Arc<AuthCreds>,
    ) -> Result<(), ShellError> {
        let cancel = CancellationToken::new();
        let label = OpLabel {
            op: "rm",
            path: name.clone(),
        };
        let removed = async {
            let mut lease = self.lease_as(&cancel, creds).await?;
            guarded(&mut lease, &cancel, CLEANUP_LIMIT, &mut |o| {
                let (dir, name) = (dir.clone(), name.clone());
                Box::pin(async move { o.remove(&dir, name.as_bytes()).await })
            })
            .await
            .map_err(|f| f.into_error(&label, OpKind::Mutate, CLEANUP_LIMIT))
        };
        match tokio::time::timeout(CLEANUP_LIMIT, removed).await {
            Err(_) => Err(ShellError::Timeout {
                op: "rm",
                secs: CLEANUP_LIMIT.as_secs(),
            }),
            Ok(Err(e)) if e.nfs().is_some_and(NfsError::is_not_found) => Ok(()),
            Ok(r) => r,
        }
    }

    /// Records one command's findings and file counts in this session's scan (kind `shell`),
    /// which the first call starts.
    pub(crate) async fn record(
        &mut self,
        batch: Vec<Finding>,
        files: FileCounts,
    ) -> Result<RecordCounts, ShellError> {
        let host = self.target.as_ref().ok_or(ShellError::NoHost)?;
        let m = self.mount.as_ref().ok_or(ShellError::NotMounted)?;
        let at = RecordAt {
            host,
            export: &m.export,
            version: m.version,
            root: &m.root.attrs,
            harvested: &self.harvested,
            settings: serde_json::json!({
                "version": self.version_pref.as_str(),
                "auto_cycle": self.auto_cycle,
                "uid": self.identity.uid,
            }),
        };
        self.recorder.record(at, batch, files).await
    }

    pub(crate) fn database_in_use(&self) -> Option<[PathBuf; 4]> {
        self.recorder.files()
    }

    pub(crate) fn recording(&self) -> Option<String> {
        self.recorder.summary()
    }

    /// Ends the scan row, closes every connection and waits a bounded time for the closes.
    pub(crate) async fn shutdown(&mut self, outcome: ScanOutcome) -> Result<(), ShellError> {
        let finished = self.recorder.finish(outcome).await.map(drop);
        if let Some(m) = self.mount.take() {
            self.retire(m);
        }
        self.cancel.cancel();
        self.tasks.close();
        let _ = tokio::time::timeout(SHUTDOWN_WAIT, self.tasks.wait()).await;
        finished
    }

    /// Waits for retired mounts to finish closing.
    #[cfg(test)]
    pub(crate) async fn settled(&self) {
        self.tasks.close();
        self.tasks.wait().await;
        self.tasks.reopen();
    }
}

fn getattr_op(
    fh: NfsFh,
) -> impl for<'o> FnMut(&'o mut dyn NfsOps) -> OpFuture<'o, NfsAttrs> + Send {
    move |o| {
        let fh = fh.clone();
        Box::pin(async move { o.getattr(&fh).await })
    }
}

fn lookup_op(
    dir: NfsFh,
    name: Vec<u8>,
) -> impl for<'o> FnMut(&'o mut dyn NfsOps) -> OpFuture<'o, (NfsFh, NfsAttrs)> + Send {
    move |o| {
        let (dir, name) = (dir.clone(), name.clone());
        Box::pin(async move { o.lookup(&dir, &name).await })
    }
}
