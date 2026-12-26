//! What every discovery task shares, and the bounded step helpers every await goes through.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::error::{DiscoveryError, OpError, StepError};
use super::targets::{Resolve, SystemResolver};
use crate::classifier::RuleSet;
use crate::config::NifflerConfig;
use crate::core::ServerPath;
use crate::nfs::{AuthCreds, ConnectOptions, ConnectorFactory, NfsOps, NfsVersion, PrivilegedPort};
use crate::output::SinkTx;
use crate::pipeline::conn::OpFuture;
use crate::pipeline::{ConnectionManager, ExportMsg, Lease, PipelineStats, RetryPolicy};

/// Exports of one host processed at a time.
pub const EXPORTS_PER_HOST: usize = 4;
/// After this a check reports itself deferred.
pub const CHECK_SLOT_WAIT: Duration = Duration::from_secs(120);
/// Lets the transport's own per-RPC deadline answer first.
const OP_SLACK: Duration = Duration::from_secs(1);
/// After this a cancelled stage aborts its tasks.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct DiscoveryLimits {
    pub probe_concurrency: NonZeroUsize,
    pub host_concurrency: NonZeroUsize,
    /// Portmap, MOUNT EXPORT and name resolution.
    pub step_timeout: Duration,
    pub probe_timeout: Duration,
    pub listing_retry: RetryPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckConfig {
    /// `discovery.check_subtree_escape` (opt-in).
    pub subtree_escape: bool,
    /// `discovery.root_squash_probe` (default on).
    pub root_squash: bool,
}

pub struct DiscoveryCtx {
    pub conns: ConnectionManager,
    pub factory: ConnectorFactory,
    /// `factory` without reserved source ports, for the InsecurePort check; `None` when the
    /// factory cannot be rebuilt.
    pub unprivileged: Option<ConnectorFactory>,
    pub probe: Arc<dyn crate::nfs::ServiceProbe>,
    pub resolver: Arc<dyn Resolve>,
    pub opts: ConnectOptions,
    pub forced: Option<NfsVersion>,
    pub primary: Arc<AuthCreds>,
    pub rules: Arc<RuleSet>,
    pub stats: Arc<PipelineStats>,
    pub token: CancellationToken,
    pub limits: DiscoveryLimits,
    pub checks: CheckConfig,
    claims: Mutex<HashSet<(Arc<str>, ServerPath)>>,
    name_ips: Mutex<HashSet<IpAddr>>,
    pub(crate) warned_v4: AtomicBool,
}

impl fmt::Debug for DiscoveryCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryCtx")
            .field("limits", &self.limits)
            .field("checks", &self.checks)
            .field("forced", &self.forced)
            .finish_non_exhaustive()
    }
}

fn nonzero(v: usize, key: &str) -> Result<NonZeroUsize, DiscoveryError> {
    NonZeroUsize::new(v).ok_or_else(|| DiscoveryError::Config(format!("{key} must be at least 1")))
}

fn positive(d: Duration, key: &str) -> Result<Duration, DiscoveryError> {
    if d.is_zero() {
        return Err(DiscoveryError::Config(format!("{key} must be positive")));
    }
    Ok(d)
}

impl DiscoveryCtx {
    /// Zero counts and durations are refused here too, behind `NifflerConfig::validate`.
    pub fn from_config(
        cfg: &NifflerConfig,
        conns: ConnectionManager,
        factory: ConnectorFactory,
        rules: Arc<RuleSet>,
        stats: Arc<PipelineStats>,
        token: CancellationToken,
    ) -> Result<Self, DiscoveryError> {
        let d = &cfg.discovery;
        let step_timeout = positive(
            Duration::from_secs(d.timeout_secs),
            "discovery.timeout_secs",
        )?;
        let limits = DiscoveryLimits {
            probe_concurrency: nonzero(d.probe_concurrency, "discovery.probe_concurrency")?,
            host_concurrency: nonzero(d.tasks, "discovery.tasks")?,
            step_timeout,
            probe_timeout: positive(
                Duration::from_millis(d.probe_timeout_ms),
                "discovery.probe_timeout_ms",
            )?,
            listing_retry: RetryPolicy::new(Duration::from_millis(500), Duration::from_secs(5), 1),
        };
        let unprivileged = factory
            .derive(|o| o.privileged_port = PrivilegedPort::Never)
            .inspect_err(|e| tracing::warn!("the insecure-port check cannot run: {e}"))
            .ok();
        Ok(Self {
            unprivileged,
            probe: factory.probe_within(limits.probe_timeout),
            resolver: Arc::new(SystemResolver {
                timeout: step_timeout,
            }),
            opts: factory.options().clone(),
            forced: cfg.nfs.version.forced(),
            primary: Arc::new(cfg.auth.creds()),
            conns,
            factory,
            rules,
            stats,
            token,
            limits,
            checks: CheckConfig {
                subtree_escape: d.check_subtree_escape,
                root_squash: d.root_squash_probe,
            },
            claims: Mutex::default(),
            name_ips: Mutex::default(),
            warned_v4: AtomicBool::new(false),
        })
    }

    /// False for a repeat: a listing entry twice, or an explicit export the listing also has.
    pub(crate) fn claim_export(&self, addr: &Arc<str>, export: &ServerPath) -> bool {
        self.claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((Arc::clone(addr), export.clone()))
    }

    /// The addresses of `ips` no other name target claimed yet, now claimed.
    pub(crate) fn claim_ips(&self, ips: &[IpAddr]) -> Vec<IpAddr> {
        let mut claimed = self.name_ips.lock().unwrap_or_else(PoisonError::into_inner);
        ips.iter()
            .copied()
            .filter(|ip| claimed.insert(*ip))
            .collect()
    }

    /// A single NFS call on a pooled lease.
    pub(crate) fn op_limit(&self) -> Duration {
        self.opts.rpc_timeout + OP_SLACK
    }

    /// One READDIRPLUS page, which on v4 may first wait for a listing permit.
    pub(crate) fn page_limit(&self) -> Duration {
        self.opts.max_list_time()
    }

    /// A pooled lease: a connect (or the wait for an idle connection), then root attributes.
    pub(crate) fn lease_limit(&self) -> Duration {
        self.opts.max_connect_time() + 2 * self.opts.rpc_timeout + CHECK_SLOT_WAIT
    }
}

#[derive(Clone)]
pub struct DiscoverySinks {
    pub sink: SinkTx,
    /// `None` in recon: nothing is walked.
    pub exports: Option<mpsc::Sender<ExportMsg>>,
}

impl fmt::Debug for DiscoverySinks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoverySinks")
            .field("walks", &self.exports.is_some())
            .finish_non_exhaustive()
    }
}

pub(crate) async fn bounded<T>(
    token: &CancellationToken,
    limit: Duration,
    op: &'static str,
    fut: impl Future<Output = T>,
) -> Result<T, StepError> {
    tokio::select! {
        biased;
        () = token.cancelled() => Err(StepError::Cancelled),
        r = tokio::time::timeout(limit, fut) => r.map_err(|_| StepError::Timeout { op, after: limit }),
    }
}

/// The tasks of a cancelled stage watch the token themselves, so nested stages drain too.
pub(crate) async fn drain<T: 'static>(set: &mut JoinSet<T>) {
    let joined = tokio::time::timeout(DRAIN_GRACE, async {
        while set.join_next().await.is_some() {}
    })
    .await;
    if joined.is_err() {
        set.abort_all();
        while set.join_next().await.is_some() {}
    }
}

/// `Lease::call` poisons the lease when its future is dropped, so a timeout or cancel here never
/// returns a desynced connection to the pool.
pub(crate) async fn bounded_call<'a, T>(
    token: &CancellationToken,
    lease: &'a mut Lease,
    limit: Duration,
    op: &'static str,
    f: impl FnOnce(&'a mut dyn NfsOps) -> OpFuture<'a, T>,
) -> Result<T, OpError> {
    bounded(token, limit, op, lease.call(f))
        .await
        .map_err(OpError::Step)?
        .map_err(OpError::Nfs)
}
