//! The one owner of a run's NFS connections: a per-host and a global cap that count every live
//! connection (connecting, leased, idle and closing), FIFO waiters, an idle pool per (export,
//! version), and a per-host breaker that defers work instead of dropping it.

mod health;
mod lease;
mod state;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::NifflerConfig;
use crate::core::ServerPath;
use crate::nfs::{AuthCreds, ConnectorFactory, NfsError, NfsOps, NfsVersion};

use super::retry::Verdict;
use super::stats::{Counter, PipelineStats};
pub(crate) use health::HostState;
use health::{AfterProbe, Health};
pub use health::{BreakerConfig, HealthPolicy};
pub(crate) use lease::Lease;
pub(crate) use lease::OpFuture;
use state::{Caps, Close, Grant, HostId, IdleConn, PoolKey, State, Take};

pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const REAP_EVERY: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const VALIDATE_AFTER: Duration = Duration::from_secs(15);
const ZOMBIE_SLACK: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ConnLimits {
    pub max_per_host: NonZeroUsize,
    pub max_total: NonZeroUsize,
    pub idle_timeout: Duration,
    /// Idle connections older than this are pinged before reuse.
    pub validate_after: Duration,
    pub max_idle_total: usize,
    pub health: HealthPolicy,
}

impl ConnLimits {
    #[must_use]
    pub fn from_config(cfg: &NifflerConfig, max_total: NonZeroUsize) -> Self {
        Self {
            max_per_host: NonZeroUsize::new(cfg.nfs.max_connections_per_host)
                .unwrap_or(NonZeroUsize::MIN),
            max_total,
            idle_timeout: IDLE_TIMEOUT,
            validate_after: VALIDATE_AFTER,
            max_idle_total: (max_total.get() / 2).max(1),
            health: HealthPolicy::Enabled(BreakerConfig::from_config(&cfg.health)),
        }
    }

    const fn caps(&self) -> Caps {
        Caps {
            per_host: self.max_per_host.get(),
            total: self.max_total.get(),
            idle_total: self.max_idle_total,
        }
    }
}

/// Connections are pooled by (export, version); `creds` is the identity a lease starts with.
#[derive(Debug, Clone)]
pub(crate) struct ConnKey {
    pub export: ServerPath,
    pub version: NfsVersion,
    pub creds: Arc<AuthCreds>,
}

impl ConnKey {
    fn pool_key(&self) -> PoolKey {
        (self.export.clone(), self.version)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LeaseError {
    #[error("cancelled")]
    Cancelled,
    #[error("host {0} unavailable for longer than the configured maximum")]
    HostUnavailable(Arc<str>),
    #[error("host {0} is cooling down")]
    Deferred(Arc<str>),
    #[error("connect: {0}")]
    Connect(#[source] NfsError),
    #[error("connect timed out after {0:?}")]
    ConnectTimeout(Duration),
    /// File descriptors, v4 worker threads or reserved ports ran out here, not at the server.
    #[error("local resource limit: {0}")]
    LocalResources(#[source] NfsError),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConnError {
    #[error(transparent)]
    Lease(#[from] LeaseError),
    #[error(transparent)]
    Nfs(#[from] NfsError),
}

impl ConnError {
    /// `tripped`: the host's breaker tripped since the attempt leased, so the failure was an
    /// outage and the item keeps its retry budget.
    #[must_use]
    pub(crate) fn verdict(&self, tripped: bool) -> Verdict {
        let outage = if tripped {
            Verdict::RetryAfterOutage
        } else {
            Verdict::Retry
        };
        match self {
            Self::Lease(
                LeaseError::Cancelled | LeaseError::HostUnavailable(_) | LeaseError::Deferred(_),
            ) => Verdict::Fatal,
            Self::Lease(LeaseError::Connect(e))
                if self.is_export_level() || e.should_cycle_uid() =>
            {
                Verdict::Fatal
            }
            Self::Lease(LeaseError::Connect(e)) if e.is_connectivity() => outage,
            Self::Lease(LeaseError::ConnectTimeout(_)) => outage,
            Self::Lease(LeaseError::LocalResources(_)) => Verdict::Retry,
            Self::Nfs(e) if e.is_connectivity() || e.poisons_connection() => outage,
            Self::Lease(LeaseError::Connect(e)) | Self::Nfs(e) if e.is_retryable() => {
                Verdict::Retry
            }
            Self::Lease(LeaseError::Connect(_)) | Self::Nfs(_) => Verdict::Fatal,
        }
    }

    /// Denied for this identity: the next candidate may succeed.
    #[must_use]
    pub(crate) const fn is_denied(&self) -> bool {
        match self {
            Self::Nfs(e) | Self::Lease(LeaseError::Connect(e)) => e.should_cycle_uid(),
            Self::Lease(_) => false,
        }
    }

    #[must_use]
    pub(crate) const fn is_vanished(&self) -> bool {
        matches!(self, Self::Nfs(NfsError::NotFound | NfsError::StaleHandle))
    }

    /// The export cannot be mounted with these settings. Narrower than
    /// [`NfsError::is_export_level`]: a refused reserved bind is a local problem.
    #[must_use]
    pub(crate) const fn is_export_level(&self) -> bool {
        matches!(
            self,
            Self::Lease(LeaseError::Connect(
                NfsError::MountRefused(_)
                    | NfsError::AuthRequired(_)
                    | NfsError::ProgramUnavailable { .. }
            ))
        )
    }
}

struct HostSlot {
    id: HostId,
    addr: Arc<str>,
    health: Health,
    /// The breaker probes with the latest key that connected, else the latest one tried.
    tried_key: Mutex<Option<ConnKey>>,
    good_key: Mutex<Option<ConnKey>>,
    /// Pool keys that connected at least once. The first connect of a key runs alone, so the
    /// connector's per-host caches (v3 ports and mount handles) are filled once.
    warm: Mutex<HashSet<PoolKey>>,
    gates: Mutex<HashMap<PoolKey, Arc<tokio::sync::Mutex<()>>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Interned per address, so cheap to clone and compare.
#[derive(Clone)]
pub(crate) struct HostRef(Arc<HostSlot>);

impl std::fmt::Debug for HostRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HostRef").field(&self.0.addr).finish()
    }
}

impl HostRef {
    fn new(id: HostId, addr: &str) -> Self {
        Self(Arc::new(HostSlot {
            id,
            addr: addr.into(),
            health: Health::default(),
            tried_key: Mutex::new(None),
            good_key: Mutex::new(None),
            warm: Mutex::new(HashSet::new()),
            gates: Mutex::new(HashMap::new()),
        }))
    }

    #[must_use]
    pub(crate) fn addr(&self) -> &Arc<str> {
        &self.0.addr
    }

    #[must_use]
    pub(crate) fn state(&self) -> HostState {
        self.0.health.state()
    }

    #[must_use]
    pub(crate) fn trips(&self) -> u64 {
        self.0.health.trips()
    }

    pub(crate) fn id(&self) -> HostId {
        self.0.id
    }

    fn is_warm(&self, key: &PoolKey) -> bool {
        lock(&self.0.warm).contains(key)
    }

    fn gate(&self, key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(lock(&self.0.gates).entry(key.clone()).or_default())
    }

    fn warmed(&self, key: &PoolKey) {
        lock(&self.0.warm).insert(key.clone());
        lock(&self.0.gates).remove(key);
    }
}

/// Bounds derived from the factory's connect options, so nothing invents its own.
#[derive(Debug, Clone, Copy)]
struct Watchdogs {
    connect: Duration,
    ping: Duration,
    zombie_grace: Duration,
}

pub(crate) struct Inner {
    factory: ConnectorFactory,
    limits: ConnLimits,
    caps: Caps,
    watchdogs: Watchdogs,
    state: Mutex<State>,
    hosts: Mutex<HashMap<Arc<str>, HostRef>>,
    next_host: AtomicU64,
    health_gen: watch::Sender<u64>,
    tasks: TaskTracker,
    token: CancellationToken,
    stats: Arc<PipelineStats>,
    runtime: Handle,
    warned_local: AtomicBool,
    warned_port: AtomicBool,
}

#[derive(Clone)]
pub struct ConnectionManager {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ConnectionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionManager")
            .field("limits", &self.inner.limits)
            .finish_non_exhaustive()
    }
}

/// For tests and diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ConnSnapshot {
    pub total: usize,
    pub closing: usize,
    pub hosts: BTreeMap<String, HostSnapshot>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HostSnapshot {
    pub open: usize,
    pub idle: usize,
    pub closing: usize,
    pub waiters: usize,
}

impl ConnectionManager {
    /// # Panics
    /// Outside a tokio runtime.
    #[must_use]
    pub fn new(factory: ConnectorFactory, limits: ConnLimits, cancel: CancellationToken) -> Self {
        Self::with_stats(factory, limits, cancel, Arc::default())
    }

    #[must_use]
    pub(crate) fn with_stats(
        factory: ConnectorFactory,
        limits: ConnLimits,
        cancel: CancellationToken,
        stats: Arc<PipelineStats>,
    ) -> Self {
        let opts = factory.options();
        let watchdogs = Watchdogs {
            connect: opts.max_connect_time(),
            ping: opts.rpc_timeout,
            zombie_grace: opts
                .max_connect_time()
                .max(opts.max_op_time())
                .max(opts.max_list_time())
                .saturating_add(ZOMBIE_SLACK),
        };
        Self {
            inner: Arc::new(Inner {
                caps: limits.caps(),
                factory,
                limits,
                watchdogs,
                state: Mutex::new(State::default()),
                hosts: Mutex::new(HashMap::new()),
                next_host: AtomicU64::new(0),
                health_gen: watch::Sender::new(0),
                tasks: TaskTracker::new(),
                token: cancel.child_token(),
                stats,
                runtime: Handle::current(),
                warned_local: AtomicBool::new(false),
                warned_port: AtomicBool::new(false),
            }),
        }
    }

    #[must_use]
    pub(crate) fn limits(&self) -> &ConnLimits {
        &self.inner.limits
    }

    #[must_use]
    pub(crate) fn host(&self, addr: &str) -> HostRef {
        let mut hosts = lock(&self.inner.hosts);
        if let Some(h) = hosts.get(addr) {
            return h.clone();
        }
        let id = self.inner.next_host.fetch_add(1, Ordering::Relaxed);
        let host = HostRef::new(id, addr);
        hosts.insert(Arc::clone(host.addr()), host.clone());
        host
    }

    /// Waits through a cooldown; fails only on cancel, give-up or connect errors.
    pub(crate) async fn lease(&self, host: &HostRef, key: ConnKey) -> Result<Lease, LeaseError> {
        self.inner.lease(host, key, false).await
    }

    /// [`lease`](Self::lease) that returns `Deferred` instead of waiting while the host cools
    /// down, so the caller can requeue the work.
    pub(crate) async fn lease_or_defer(
        &self,
        host: &HostRef,
        key: ConnKey,
    ) -> Result<Lease, LeaseError> {
        self.inner.lease(host, key, true).await
    }

    /// A slot for a connection the caller opens and closes itself. It counts against the per-host
    /// and global caps like a lease but never touches the host's health; at the host's cap, its
    /// idle connections are closed to make room.
    pub(crate) async fn acquire_raw(&self, host: &HostRef) -> Result<RawPermit, LeaseError> {
        let key = raw_key();
        loop {
            match self.inner.acquire(host, &key, false).await? {
                Some(Grant::Slot) => {
                    return Ok(RawPermit {
                        inner: Arc::clone(&self.inner),
                        host: host.id(),
                    });
                }
                Some(grant) => self.inner.unuse(host, &key, grant),
                None if host.state() == HostState::Unavailable => {
                    return Err(LeaseError::HostUnavailable(Arc::clone(host.addr())));
                }
                None => {}
            }
        }
    }

    /// Someone else needs the connection a holder keeps between operations: a waiter for `host`,
    /// or another host whose turn it is. The holder should hand its lease back.
    #[must_use]
    pub(crate) fn should_yield(&self, host: &HostRef) -> bool {
        let st = lock(&self.inner.state);
        st.hosts.get(&host.id()).is_some_and(|e| e.waiters() > 0)
            || st.must_yield(host.id(), &self.inner.caps)
    }

    /// Bumps on every host state change.
    #[must_use]
    pub(crate) fn health_changes(&self) -> watch::Receiver<u64> {
        self.inner.health_gen.subscribe()
    }

    pub(crate) fn spawn_reaper(&self) {
        let inner = Arc::clone(&self.inner);
        self.inner.spawn(async move {
            let mut tick = tokio::time::interval(REAP_EVERY);
            loop {
                tokio::select! {
                    biased;
                    () = inner.token.cancelled() => return,
                    _ = tick.tick() => {}
                }
                let Some(cutoff) = Instant::now().checked_sub(inner.limits.idle_timeout) else {
                    continue;
                };
                let mut closes = Vec::new();
                lock(&inner.state).drain_idle(None, Some(cutoff), &mut closes);
                inner.apply(closes);
            }
        });
    }

    /// Waits at most `SHUTDOWN_GRACE` for every close, connect and probe still running.
    pub async fn shutdown(&self) {
        let inner = &self.inner;
        inner.token.cancel();
        let mut closes = Vec::new();
        {
            let mut st = lock(&inner.state);
            st.closed = true;
            st.fail_all_waiters();
            st.drain_idle(None, None, &mut closes);
        }
        inner.apply(closes);
        inner.tasks.close();
        if tokio::time::timeout(SHUTDOWN_GRACE, inner.tasks.wait())
            .await
            .is_err()
        {
            let open = lock(&inner.state).total;
            tracing::warn!("{open} NFS connection(s) still closing after {SHUTDOWN_GRACE:?}");
        }
    }

    #[must_use]
    pub(crate) fn snapshot(&self) -> ConnSnapshot {
        let names: HashMap<HostId, String> = lock(&self.inner.hosts)
            .values()
            .map(|h| (h.id(), h.addr().to_string()))
            .collect();
        let st = lock(&self.inner.state);
        ConnSnapshot {
            total: st.total,
            closing: st.closing,
            hosts: st
                .hosts
                .iter()
                .map(|(id, e)| {
                    (
                        names.get(id).cloned().unwrap_or_else(|| id.to_string()),
                        HostSnapshot {
                            open: e.open,
                            idle: e.idle_len(),
                            closing: e.closing,
                            waiters: e.waiters(),
                        },
                    )
                })
                .collect(),
        }
    }
}

/// No export path is empty, so no idle connection is ever handed to a raw waiter.
fn raw_key() -> PoolKey {
    (ServerPath::from_raw_str(""), NfsVersion::V3)
}

/// A slot from [`ConnectionManager::acquire_raw`]; dropping it frees the slot.
pub(crate) struct RawPermit {
    inner: Arc<Inner>,
    host: HostId,
}

impl std::fmt::Debug for RawPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawPermit").finish_non_exhaustive()
    }
}

impl Drop for RawPermit {
    fn drop(&mut self) {
        let mut closes = Vec::new();
        lock(&self.inner.state).free_slot(self.host, &self.inner.caps, &mut closes);
        self.inner.apply(closes);
    }
}

/// Dropped before its grant was taken, it leaves the queue and hands back a grant that raced in.
struct Waiting<'a> {
    inner: &'a Arc<Inner>,
    host: HostId,
    key: PoolKey,
    id: u64,
    rx: oneshot::Receiver<Grant>,
    done: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut closes = Vec::new();
        {
            let mut st = lock(&self.inner.state);
            st.withdraw(self.host, self.id, &self.inner.caps, &mut closes);
            match self.rx.try_recv() {
                Ok(Grant::Idle(conn)) => {
                    st.give_back(
                        self.host,
                        self.key.clone(),
                        conn,
                        &self.inner.caps,
                        &mut closes,
                    );
                }
                Ok(Grant::Slot) => st.free_slot(self.host, &self.inner.caps, &mut closes),
                Err(_) => {}
            }
        }
        self.inner.apply(closes);
    }
}

/// A connection between the pool, or its connect, and a lease. Dropped there, a ping may still
/// be in flight, so it is closed.
struct Held {
    inner: Arc<Inner>,
    host: HostRef,
    conn: Option<IdleConn>,
}

impl Held {
    fn new(inner: &Arc<Inner>, host: &HostRef, conn: IdleConn) -> Self {
        Self {
            inner: Arc::clone(inner),
            host: host.clone(),
            conn: Some(conn),
        }
    }

    fn ops(&mut self) -> Option<&mut Box<dyn NfsOps>> {
        self.conn.as_mut().map(|c| &mut c.ops)
    }

    fn take(&mut self) -> Option<IdleConn> {
        self.conn.take()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.inner.zombie(&self.host, conn);
        }
    }
}

/// Frees a reserved slot unless the connect it was reserved for succeeded.
struct Reserved {
    inner: Option<Arc<Inner>>,
    host: HostId,
}

impl Drop for Reserved {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let mut closes = Vec::new();
            lock(&inner.state).free_slot(self.host, &inner.caps, &mut closes);
            inner.apply(closes);
        }
    }
}

type Connected = Result<Box<dyn NfsOps>, LeaseError>;

impl Inner {
    fn spawn(&self, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        drop(self.runtime.spawn(self.tasks.track_future(fut)));
    }

    fn bump(&self) {
        self.health_gen.send_modify(|g| *g = g.wrapping_add(1));
    }

    const fn breaker(&self) -> Option<&BreakerConfig> {
        match &self.limits.health {
            HealthPolicy::Enabled(cfg) => Some(cfg),
            HealthPolicy::Disabled => None,
        }
    }

    pub(crate) fn record_success(&self, host: &HostRef) {
        if self.breaker().is_some() {
            host.0.health.success();
        }
    }

    pub(crate) fn record_failure(self: &Arc<Self>, host: &HostRef) {
        let Some(cfg) = self.breaker() else {
            return;
        };
        let now = Instant::now();
        let Some(until) = host.0.health.failure(cfg, now) else {
            return;
        };
        self.stats.inc(Counter::HostCooldowns);
        tracing::warn!(
            host = %host.addr(),
            "host is not answering; its work waits {:?} for a probe",
            until.saturating_duration_since(now)
        );
        let mut closes = Vec::new();
        lock(&self.state).drain_idle(Some(host.id()), None, &mut closes);
        self.apply(closes);
        self.ensure_probe(host);
        self.bump();
    }

    fn ensure_probe(self: &Arc<Self>, host: &HostRef) {
        if self.breaker().is_none() || self.token.is_cancelled() {
            return;
        }
        let inner = Arc::clone(self);
        let probed = host.clone();
        host.0.health.claim_probe(|claim| {
            self.runtime
                .spawn(self.tasks.track_future(probe_loop(inner, probed, claim)))
                .abort_handle()
        });
    }

    /// Closes each connection and frees its slot once its closer resolves (or after the
    /// zombie grace, with a warning).
    fn apply(self: &Arc<Self>, closes: Vec<Close>) {
        for (host, conn) in closes {
            self.close(host, conn, false);
        }
    }

    fn close(self: &Arc<Self>, host: HostId, conn: IdleConn, zombie: bool) {
        let inner = Arc::clone(self);
        let grace = self.watchdogs.zombie_grace;
        self.spawn(async move {
            if tokio::time::timeout(grace, conn.ops.into_closer())
                .await
                .is_err()
            {
                tracing::warn!(
                    "an NFS connection did not close within {grace:?}; releasing its slot"
                );
            }
            let mut closes = Vec::new();
            lock(&inner.state).close_done(host, zombie, &inner.caps, &mut closes);
            inner.apply(closes);
        });
    }

    fn zombie(self: &Arc<Self>, host: &HostRef, conn: IdleConn) {
        self.stats.inc(Counter::ConnsPoisoned);
        lock(&self.state).zombie_one(host.id());
        self.close(host.id(), conn, true);
    }

    pub(crate) fn release(
        self: &Arc<Self>,
        host: &HostRef,
        key: PoolKey,
        creds: Arc<AuthCreds>,
        ops: Box<dyn NfsOps>,
        healthy: bool,
    ) {
        let mut st = lock(&self.state);
        let conn = IdleConn {
            id: st.next_id(),
            ops,
            since: Instant::now(),
            creds,
        };
        if !healthy {
            drop(st);
            self.zombie(host, conn);
            return;
        }
        let mut closes = Vec::new();
        st.give_back(host.id(), key, conn, &self.caps, &mut closes);
        drop(st);
        self.apply(closes);
    }

    fn unuse(self: &Arc<Self>, host: &HostRef, key: &PoolKey, grant: Grant) {
        let mut closes = Vec::new();
        {
            let mut st = lock(&self.state);
            match grant {
                Grant::Idle(conn) => {
                    st.give_back(host.id(), key.clone(), conn, &self.caps, &mut closes)
                }
                Grant::Slot => st.free_slot(host.id(), &self.caps, &mut closes),
            }
        }
        self.apply(closes);
    }

    async fn lease(
        self: &Arc<Self>,
        host: &HostRef,
        key: ConnKey,
        defer: bool,
    ) -> Result<Lease, LeaseError> {
        let pk = key.pool_key();
        *lock(&host.0.tried_key) = Some(key.clone());
        loop {
            self.gate(host, defer).await?;
            let Some(grant) = self.acquire(host, &pk, false).await? else {
                continue;
            };
            if host.state() != HostState::Closed {
                self.unuse(host, &pk, grant);
                continue;
            }
            match grant {
                Grant::Idle(conn) => {
                    if let Some(lease) = self.reuse(host, &pk, &key, conn).await? {
                        return Ok(lease);
                    }
                }
                Grant::Slot => {
                    let mut held = self.connect(host, &pk, &key).await?;
                    if let Some(conn) = held.take() {
                        return Ok(self.lease_of(host, pk, conn.creds, conn.ops));
                    }
                }
            }
        }
    }

    fn lease_of(
        self: &Arc<Self>,
        host: &HostRef,
        key: PoolKey,
        creds: Arc<AuthCreds>,
        ops: Box<dyn NfsOps>,
    ) -> Lease {
        Lease {
            root: ops.root_handle().clone(),
            conn: Some(ops),
            key,
            creds,
            host: host.clone(),
            mgr: Arc::clone(self),
            poisoned: false,
        }
    }

    async fn gate(self: &Arc<Self>, host: &HostRef, defer: bool) -> Result<(), LeaseError> {
        let mut changes = self.health_gen.subscribe();
        loop {
            if self.token.is_cancelled() {
                return Err(LeaseError::Cancelled);
            }
            match host.state() {
                HostState::Closed => return Ok(()),
                HostState::Unavailable => {
                    return Err(LeaseError::HostUnavailable(Arc::clone(host.addr())));
                }
                HostState::Open { .. } | HostState::Probing => {
                    self.ensure_probe(host);
                    if defer {
                        return Err(LeaseError::Deferred(Arc::clone(host.addr())));
                    }
                    tokio::select! {
                        biased;
                        () = self.token.cancelled() => return Err(LeaseError::Cancelled),
                        changed = changes.changed() => if changed.is_err() {
                            return Err(LeaseError::Cancelled);
                        },
                    }
                }
            }
        }
    }

    /// `None`: the queue was dropped under the waiter (host given up or shutdown); re-check.
    async fn acquire(
        self: &Arc<Self>,
        host: &HostRef,
        key: &PoolKey,
        first: bool,
    ) -> Result<Option<Grant>, LeaseError> {
        let mut closes = Vec::new();
        let taken = {
            let mut st = lock(&self.state);
            if st.closed {
                return Err(LeaseError::Cancelled);
            }
            if first {
                st.take_first(host.id(), key, &self.caps, &mut closes)
            } else {
                st.take(host.id(), key, &self.caps, &mut closes)
            }
        };
        self.apply(closes);
        let (id, rx) = match taken {
            Take::Got(grant) => return Ok(Some(grant)),
            Take::Queued(id, rx) => (id, rx),
        };
        let mut waiting = Waiting {
            inner: self,
            host: host.id(),
            key: key.clone(),
            id,
            rx,
            done: false,
        };
        tokio::select! {
            biased;
            () = self.token.cancelled() => Err(LeaseError::Cancelled),
            grant = &mut waiting.rx => {
                waiting.done = true;
                Ok(grant.ok())
            }
        }
    }

    async fn reuse(
        self: &Arc<Self>,
        host: &HostRef,
        key: &PoolKey,
        want: &ConnKey,
        conn: IdleConn,
    ) -> Result<Option<Lease>, LeaseError> {
        let stale = conn.since.elapsed() >= self.limits.validate_after;
        let mut held = Held::new(self, host, conn);
        let usable = held.ops().is_some_and(|o| o.is_usable());
        if !usable {
            return Ok(None);
        }
        if stale {
            let ping = self.watchdogs.ping;
            let Some(ops) = held.ops() else {
                return Ok(None);
            };
            if !matches!(tokio::time::timeout(ping, ops.ping()).await, Ok(Ok(()))) {
                return Ok(None);
            }
        }
        let Some(conn) = held.take() else {
            return Ok(None);
        };
        let mut lease = self.lease_of(host, key.clone(), conn.creds, conn.ops);
        lease.set_creds(&want.creds).map_err(LeaseError::Connect)?;
        Ok(Some(lease))
    }

    /// Connects in a task the manager owns, so a caller that gives up never leaves a
    /// half-open mount outside the caps: the finished connection goes to the pool instead.
    async fn connect(
        self: &Arc<Self>,
        host: &HostRef,
        key: &PoolKey,
        want: &ConnKey,
    ) -> Result<Held, LeaseError> {
        let (tx, rx) = oneshot::channel::<Result<Held, LeaseError>>();
        let inner = Arc::clone(self);
        let (host_c, key_c, want_c) = (host.clone(), key.clone(), want.clone());
        let mut reserved = Reserved {
            inner: Some(Arc::clone(self)),
            host: host.id(),
        };
        self.spawn(async move {
            let result = inner.connect_now(&host_c, &key_c, &want_c).await;
            match result {
                Ok(ops) => {
                    let conn = IdleConn {
                        id: lock(&inner.state).next_id(),
                        ops,
                        since: Instant::now(),
                        creds: want_c.creds,
                    };
                    let held = Held::new(&inner, &host_c, conn);
                    drop(reserved.inner.take());
                    if let Err(Ok(mut held)) = tx.send(Ok(held))
                        && held.ops().is_some_and(|o| o.is_usable())
                        && let Some(conn) = held.take()
                    {
                        inner.release(&host_c, key_c, conn.creds, conn.ops, true);
                    }
                }
                Err(e) => {
                    drop(reserved);
                    let _ = tx.send(Err(e));
                }
            }
        });
        tokio::select! {
            biased;
            () = self.token.cancelled() => Err(LeaseError::Cancelled),
            r = rx => r.unwrap_or(Err(LeaseError::Cancelled)),
        }
    }

    async fn connect_now(
        self: &Arc<Self>,
        host: &HostRef,
        key: &PoolKey,
        want: &ConnKey,
    ) -> Connected {
        let _first = if host.is_warm(key) {
            None
        } else {
            let first = host.gate(key).lock_owned().await;
            (!host.is_warm(key)).then_some(first)
        };
        let limit = self.watchdogs.connect;
        let attempt = tokio::time::timeout(
            limit,
            self.factory
                .connect(key.1, host.addr(), key.0.as_str(), &want.creds),
        )
        .await;
        match attempt {
            Ok(Ok(ops)) => {
                host.warmed(key);
                *lock(&host.0.good_key) = Some(want.clone());
                self.record_success(host);
                self.stats.inc(Counter::ConnsOpened);
                Ok(ops)
            }
            Ok(Err(e)) if e.is_local_resource() || matches!(e, NfsError::PrivilegedPort(_)) => {
                let warned = if e.is_local_resource() {
                    &self.warned_local
                } else {
                    &self.warned_port
                };
                if !warned.swap(true, Ordering::Relaxed) {
                    tracing::warn!(host = %host.addr(), "cannot open more NFS connections: {e}");
                }
                Err(LeaseError::LocalResources(e))
            }
            Ok(Err(e)) => {
                if e.is_connectivity() {
                    self.stats.inc(Counter::ErrorsConnection);
                    self.record_failure(host);
                } else {
                    self.record_success(host);
                }
                Err(LeaseError::Connect(e))
            }
            Err(_) => {
                self.stats.inc(Counter::ErrorsConnection);
                self.record_failure(host);
                Err(LeaseError::ConnectTimeout(limit))
            }
        }
    }
}

/// Releases the probe's claim and reopens a probe that never finished, so the host is probed
/// again instead of staying in `Probing`.
struct ProbeGuard {
    inner: Arc<Inner>,
    host: HostRef,
    claim: u64,
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if self
            .host
            .0
            .health
            .probe_exited(self.claim, self.inner.breaker(), Instant::now())
        {
            self.inner.bump();
        }
    }
}

enum Probe {
    Up(Option<(PoolKey, Arc<AuthCreds>, Box<dyn NfsOps>)>),
    Inconclusive,
    Down,
}

async fn probe_loop(inner: Arc<Inner>, host: HostRef, claim: u64) {
    let guard = ProbeGuard {
        inner: Arc::clone(&inner),
        host: host.clone(),
        claim,
    };
    let Some(cfg) = inner.breaker().cloned() else {
        return;
    };
    loop {
        let HostState::Open { until } = host.state() else {
            return;
        };
        tokio::select! {
            biased;
            () = inner.token.cancelled() => return,
            () = tokio::time::sleep_until(until) => {}
        }
        if !host.0.health.begin_probe(Instant::now()) {
            continue;
        }
        inner.bump();
        match probe_once(&inner, &host).await {
            Probe::Up(conn) => {
                host.0.health.probe_succeeded(Instant::now(), claim);
                tracing::info!(host = %host.addr(), "host answers again");
                if let Some((key, creds, ops)) = conn {
                    inner.release(&host, key, creds, ops, true);
                }
                inner.bump();
                break;
            }
            Probe::Inconclusive => {
                host.0.health.probe_inconclusive(&cfg, Instant::now());
                inner.bump();
            }
            Probe::Down => match host.0.health.probe_failed(&cfg, Instant::now()) {
                AfterProbe::Reopened => inner.bump(),
                AfterProbe::Unavailable { down_for } => {
                    inner.stats.inc(Counter::HostsUnavailable);
                    tracing::warn!(
                        host = %host.addr(),
                        "giving up on host after {}s without an answer; its remaining work is counted, not scanned",
                        down_for.as_secs()
                    );
                    let mut closes = Vec::new();
                    {
                        let mut st = lock(&inner.state);
                        st.fail_waiters(host.id());
                        st.drain_idle(Some(host.id()), None, &mut closes);
                    }
                    inner.apply(closes);
                    inner.bump();
                    break;
                }
            },
        }
    }
    drop(guard);
}

/// Takes a slot ahead of the host's waiters. Any server answer, a refused mount or identity
/// included, means the host is up.
async fn probe_once(inner: &Arc<Inner>, host: &HostRef) -> Probe {
    let known = lock(&host.0.good_key).clone();
    let Some(want) = known.or_else(|| lock(&host.0.tried_key).clone()) else {
        return Probe::Up(None);
    };
    let key = want.pool_key();
    let grant = match inner.acquire(host, &key, true).await {
        Ok(Some(grant)) => grant,
        Ok(None) | Err(_) => return Probe::Inconclusive,
    };
    let mut held = match grant {
        Grant::Idle(conn) => Held::new(inner, host, conn),
        Grant::Slot => match inner.connect(host, &key, &want).await {
            Ok(held) => held,
            Err(LeaseError::Connect(e)) if !e.is_connectivity() => return Probe::Up(None),
            Err(LeaseError::Connect(_) | LeaseError::ConnectTimeout(_)) => return Probe::Down,
            Err(
                LeaseError::LocalResources(_)
                | LeaseError::Cancelled
                | LeaseError::HostUnavailable(_)
                | LeaseError::Deferred(_),
            ) => return Probe::Inconclusive,
        },
    };
    let Some(ops) = held.ops() else {
        return Probe::Inconclusive;
    };
    let ping = tokio::time::timeout(inner.watchdogs.ping, ops.ping()).await;
    if !matches!(ping, Ok(Ok(()))) {
        return Probe::Down;
    }
    Probe::Up(held.take().map(|c| (key, c.creds, c.ops)))
}
